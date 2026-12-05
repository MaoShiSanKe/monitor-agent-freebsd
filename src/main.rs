//! monitor-agent-freebsd: reports one FreeBSD host to a monitor hub over
//! WebSocket.
//!
//! The wire protocol follows monitor-probe/agent v1.3.0
//! (https://github.com/monitor-probe/agent, MIT). `collect.rs` supplies the
//! FreeBSD host measurements.

mod collect;

use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

// Shares the clock `tokio::time::timeout` and `sleep` read, so deadline
// arithmetic cannot drift from the timers enforcing it, and tests can advance
// it. Outside a paused runtime this is the monotonic clock.
use tokio::time::Instant;

use anyhow::{anyhow, bail, Context, Result};
use futures_util::{Sink, SinkExt, StreamExt};
use serde::Deserialize;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio::task::JoinSet;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::handshake::client::Request;
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;
use tokio_tungstenite::tungstenite::{Error as WsError, Message};
use tokio_tungstenite::WebSocketStream;

use collect::{Collector, Facts};

struct Args {
    server: String,
    token: String,
    interval: u64,
    ifaces: collect::Ifaces,
    /// Permits plain HTTP to a hub reached at ip:port with no TLS in front.
    /// Off by default: the token would otherwise travel in the clear.
    insecure: bool,
}

fn usage() -> ! {
    eprintln!(
        "monitor-agent-freebsd {}\n\n\
         Usage: monitor-agent-freebsd --server <url> --token <token> [options]\n\n\
         Options:\n  \
           --server <url>       Hub base URL, e.g. https://hub.example.com\n  \
           --token <token>      Node token from the hub panel\n  \
           --interval <secs>    Report interval (default 1)\n  \
           --iface <list>       Count traffic on these interfaces alone, e.g.\n                       \
                                em0,vtnet0. Use `-name` to exclude an interface.\n                       \
                                Use full names. A shared-network jail's counters\n                       \
                                can include host traffic.\n  \
           --insecure           Allow plain ws:// to a remote hub; the token\n                       \
                                travels in the clear. Only for a hub reached\n                       \
                                at ip:port with no TLS in front.\n",
        env!("CARGO_PKG_VERSION")
    );
    std::process::exit(2)
}

fn parse_args() -> Result<Args> {
    let (mut server, mut token, mut interval, mut iface, mut insecure) = (None, None, 1u64, None, false);
    let mut it = std::env::args().skip(1);
    while let Some(arg) = it.next() {
        let mut value = || it.next().unwrap_or_else(|| usage());
        match arg.as_str() {
            "--server" => server = Some(value()),
            "--token" => token = Some(value()),
            "--interval" => interval = value().parse().unwrap_or_else(|_| usage()),
            "--iface" => iface = Some(value()),
            "--insecure" => insecure = true,
            "-h" | "--help" => usage(),
            other => bail!("unknown argument: {other}"),
        }
    }
    let server = server.or_else(|| std::env::var("MONITOR_SERVER").ok()).unwrap_or_else(|| usage());
    let token = token.or_else(|| std::env::var("MONITOR_TOKEN").ok()).unwrap_or_else(|| usage());
    let iface = iface.or_else(|| std::env::var("MONITOR_IFACE").ok()).unwrap_or_default();
    let ifaces = collect::Ifaces::parse(&iface).map_err(anyhow::Error::msg)?;
    Ok(Args { server, token, interval: interval.clamp(1, 3600), ifaces, insecure })
}

/// `https://host/path` -> `wss://host/path/api/agent/ws`. The token travels in
/// an Authorization header rather than the query string, keeping it out of
/// reverse-proxy access logs.
///
/// `insecure` declares that the hub has no TLS. It permits plain ws:// to a
/// remote hub and suppresses the bare-host upgrade to TLS; without the latter
/// the flag would dial a port that cannot complete a TLS handshake.
fn ws_url(server: &str, insecure: bool) -> Result<String> {
    let base = server.trim_end_matches('/');
    let scheme = if insecure { "ws" } else { "wss" };
    let (given, rest) = base.split_once("://").unwrap_or(("", base));
    let base = match given.to_ascii_lowercase().as_str() {
        "https" | "wss" => format!("wss://{rest}"),
        "http" | "ws" => format!("ws://{rest}"),
        _ => format!("{scheme}://{base}"),
    };
    // RFC 3986 places userinfo before the host, so `127.0.0.1:28080@evil.example.com`
    // reads as loopback to any check that splits at the first colon while the
    // connection goes to the name following it -- bypassing both the refusal below
    // and `--insecure`. A hub address never needs userinfo, so it is rejected.
    let authority = base.split("://").nth(1).unwrap_or("").split('/').next().unwrap_or("");
    if authority.contains('@') {
        bail!("server URL must not contain '@': the host is whatever follows it, not what precedes it");
    }
    if base.starts_with("ws://") && !insecure && !is_loopback(&base) {
        bail!(
            "refusing plaintext ws:// to a remote hub; the token would travel in the clear. \
             Pass --insecure if that hub really has no TLS"
        );
    }
    Ok(format!("{base}/api/agent/ws"))
}

/// Parses the host rather than prefix-matching it: `127.attacker.example`
/// begins with the loopback net but resolves elsewhere. IPv6 literals are
/// bracketed, so the port is not split off at the first colon. Anything that is
/// not a literal loopback address falls to the plaintext refusal, including
/// `::ffff:127.0.0.1`.
///
/// `ws_url` has already rejected an authority containing `@`, so the first
/// colon here is the port separator.
fn is_loopback(url: &str) -> bool {
    let authority = url.split("://").nth(1).unwrap_or("").split('/').next().unwrap_or("");
    let host = match authority.strip_prefix('[') {
        Some(v6) => v6.split(']').next().unwrap_or(""),
        None => authority.split(':').next().unwrap_or(""),
    };
    host.parse::<IpAddr>().map_or_else(|_| host.eq_ignore_ascii_case("localhost"), |ip| ip.is_loopback())
}

#[derive(Deserialize)]
struct Rpc {
    method: String,
    #[serde(default)]
    params: serde_json::Value,
}

#[derive(Deserialize, Clone, Debug)]
struct PingTask {
    id: i64,
    target: String,
    interval: u64,
}

fn notify(method: &str, params: serde_json::Value) -> Message {
    Message::Text(serde_json::json!({"method": method, "params": params}).to_string().into())
}

#[derive(Deserialize)]
struct Capabilities {
    #[serde(default)]
    sticky: Vec<String>,
}

const STICKY_FIELDS: [&str; 5] = ["boot_id", "iface", "mem_total", "swap_total", "disk_total"];

/// Only fields supported by the hub's report schema can be carried forward.
/// The cache starts empty on each connection and on each new declaration.
#[derive(Default)]
struct Sticky {
    sent: Vec<(&'static str, Option<serde_json::Value>)>,
}

impl Sticky {
    fn new(caps: Capabilities) -> Self {
        let sent = STICKY_FIELDS
            .into_iter()
            .filter(|field| caps.sticky.iter().any(|declared| declared == field))
            .map(|field| (field, None))
            .collect();
        Self { sent }
    }

    fn omit_unchanged(&mut self, report: &mut serde_json::Value) {
        let Some(fields) = report.as_object_mut() else { return };
        for (key, previous) in &mut self.sent {
            if let Some(value) = fields.get(*key) {
                if previous.as_ref() == Some(value) {
                    fields.remove(*key);
                } else {
                    *previous = Some(value.clone());
                }
            }
        }
    }
}

/// Writes under a deadline drawn from the remaining silence budget.
///
/// Reads and writes share one `select!` loop, so a socket that never drains
/// also stalls the watchdog; the kernel abandons such a socket only after
/// tcp_retries2, roughly fifteen minutes.
///
/// Charging the write against the remaining budget rather than a fresh
/// [`HUB_SILENCE`] bounds a stall at the end of a quiet stretch: two full
/// budgets would exceed the 120s after which the hub drops the node. An
/// exhausted budget fails the write and ends the session, as the watchdog
/// would have.
///
/// A timed-out write leaves a partial frame in the stream; every caller ends
/// the session on the error, discarding it with the socket.
async fn send(
    ws: &mut (impl Sink<Message, Error = WsError> + Unpin),
    m: Message,
    budget: Duration,
) -> Result<()> {
    tokio::time::timeout(budget, ws.send(m))
        .await
        .map_err(|_| anyhow!("write stalled for {}s", budget.as_secs()))?
        .context("write")
}

/// Some transport errors already display their source. Keep the useful
/// context and print the underlying cause once.
fn causes(error: &anyhow::Error) -> String {
    let mut line = String::new();
    for cause in error.chain().map(ToString::to_string) {
        if line.ends_with(&cause) {
            continue;
        }
        if !line.is_empty() {
            line.push_str(": ");
        }
        line.push_str(&cause);
    }
    line
}

/// Remaining silence budget, measured from the last sign of life.
///
/// Every write draws from this single window, so no sequence of writes can
/// push the give-up point beyond one [`HUB_SILENCE`] past the last frame.
fn remaining(last_frame: Instant) -> Duration {
    HUB_SILENCE.saturating_sub(last_frame.elapsed())
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    let args = parse_args()?;
    let url = ws_url(&args.server, args.insecure)?;
    let mut collector = Collector::new(args.ifaces);
    // Reported once at startup: an interface summed twice otherwise shows only
    // as a total twice the real one. One listed in --iface but absent here,
    // such as a link not yet up, is counted once it appears.
    let counted = collector.counted_ifaces();
    eprintln!(
        "counting traffic on: {}",
        if counted.is_empty() { "none".to_owned() } else { counted.join(" ") }
    );
    let mut wait = 0u64;

    loop {
        // Set by `session` once the handshake completes, so a connect that
        // never finished cannot pass its CONNECT_DEADLINE off as a session
        // that ran. `None` means never connected, which keeps the backoff
        // doubling.
        let mut connected = None;
        if let Err(e) = session(&url, &args.token, &mut collector, args.interval, &mut connected).await {
            eprintln!("session ended: {}", causes(&e));
        }
        wait = reconnect_wait(wait, connected.map_or(Duration::ZERO, |t: Instant| t.elapsed()));
        tokio::time::sleep(Duration::from_secs(wait)).await;
    }
}

/// Backoff before the next connection attempt, derived from the previous wait
/// and the duration of the session that just ended -- measured from the
/// handshake, so a peer that swallows a connect for the whole
/// [`CONNECT_DEADLINE`] earns no credit.
///
/// A session that reported for a while proves the hub reachable and the token
/// valid, so the wait resets to one second. Only short-lived sessions keep
/// doubling, which keeps an agent off a hub in a crash loop.
fn reconnect_wait(previous: u64, lasted: Duration) -> u64 {
    if lasted >= Duration::from_secs(30) {
        1
    } else {
        (previous * 2).clamp(1, 60)
    }
}

/// Deadline covering every stage of establishing a connection: resolution,
/// the TCP handshake, the TLS exchange and the HTTP upgrade.
///
/// Only the TCP handshake has a deadline of its own; the TLS exchange and the
/// HTTP upgrade have none, so a peer that accepts and then goes silent would
/// leave the handshake pending indefinitely, and the agent running without
/// reporting or logging.
///
/// Deliberately generous: a healthy connect takes a quarter of a second, the
/// slowest measured sixty. This is not a latency budget but the point past
/// which nothing is expected to arrive.
const CONNECT_DEADLINE: Duration = Duration::from_secs(120);

/// How long one of the hub's addresses may take to accept a TCP connection
/// while another remains to be tried: the first SYN and its retransmits at one
/// and three seconds. The last address has no limit of its own and is bounded
/// by [`CONNECT_DEADLINE`] alone, so a hub with a single slow address is
/// reached as before.
///
/// Without it a black-holed address -- typically an AAAA record over a v6
/// route that leads nowhere -- holds the connect for the kernel's 127 seconds
/// of SYN retries, beyond CONNECT_DEADLINE, and the address behind it is never
/// tried.
const DIAL_FALLBACK: Duration = Duration::from_secs(5);

/// The hub sends one kind of message, a probe list a few hundred bytes long.
/// Tungstenite's 64 MiB default would hand the peer this process's entire
/// memory budget.
const MAX_MESSAGE: usize = 64 * 1024;

/// How long the agent waits for any frame from the hub before giving up.
///
/// The hub pings every 30 seconds and drops an agent silent for 120. Without a
/// matching watchdog, a one-way path failure -- an expired NAT entry, a route
/// gone dark -- leaves the agent writing into a socket the kernel retransmits
/// on for fifteen minutes, long after the panel has marked the node offline.
///
/// Staying under the hub's own timeout makes the agent give up first, bounding
/// recovery at this constant rather than at tcp_retries2.
const HUB_SILENCE: Duration = Duration::from_secs(90);

const FACTS_RECHECK: Duration = Duration::from_secs(60);

/// One connection: handshake, then report until the socket closes.
async fn session(
    url: &str,
    token: &str,
    collector: &mut Collector,
    interval: u64,
    connected: &mut Option<Instant>,
) -> Result<()> {
    let request = authorized(url, token)?;
    // Keep the usual read small. The frame decoder grows the buffer for larger task lists.
    let config = WebSocketConfig::default()
        .read_buffer_size(4 * 1024)
        .max_message_size(Some(MAX_MESSAGE))
        .max_frame_size(Some(MAX_MESSAGE));
    let uri = request.uri();
    // Brackets off an IPv6 literal, which `lookup_host` parses bare.
    let host = uri
        .host()
        .context("server URL has no host")?
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_owned();
    let port = uri.port_u16().unwrap_or(if uri.scheme_str() == Some("wss") { 443 } else { 80 });
    // Collected before dialing, as the v4 it reports decides which family is
    // tried first.
    let facts = collector.facts();
    let behind_nat = facts.ipv4.parse().is_ok_and(|ip| !collect::is_public(ip));
    let connect = async {
        let stream = dial(&host, port, behind_nat).await?;
        let peer = stream.peer_addr()?;
        let (ws, _) = tokio_tungstenite::client_async_tls_with_config(request, stream, Some(config), None)
            .await
            .context("handshake")?;
        anyhow::Ok((ws, peer))
    };
    let (mut ws, peer) = tokio::time::timeout(CONNECT_DEADLINE, connect)
        .await
        .map_err(|_| anyhow!("no connection after {}s", CONNECT_DEADLINE.as_secs()))??;
    let handshake = Instant::now();
    *connected = Some(handshake);
    eprintln!("connected to {peer}");
    let echo = EchoTarget { url, token, host: &host, port, v6: !peer.is_ipv6() };
    report_session(&mut ws, collector, interval, facts, echo, handshake).await
}

async fn report_session(
    ws: &mut WebSocketStream<impl AsyncRead + AsyncWrite + Unpin>,
    collector: &mut Collector,
    interval: u64,
    mut facts: Facts,
    echo: EchoTarget<'_>,
    mut last_frame: Instant,
) -> Result<()> {
    let mut hello = serde_json::to_value(&facts)?;
    hello
        .as_object_mut()
        .context("hello facts must be a JSON object")?
        .extend(collector.capacities().await.map(|(key, value)| (key.to_owned(), value.into())));
    send(ws, notify("hello", hello), remaining(last_frame)).await?;

    let (result_tx, mut result_rx) = mpsc::channel::<Message>(64);
    let mut ping_tasks: Vec<(PingTask, tokio::task::JoinHandle<()>)> = Vec::new();
    let mut sticky = Sticky::default();
    // The baseline is taken a second before the first report, which then
    // measures CPU and network over that second even after an outage.
    collector.prime();
    let mut ticker =
        tokio::time::interval_at(Instant::now() + Duration::from_secs(1), Duration::from_secs(interval));
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut recheck = tokio::time::interval_at(Instant::now() + FACTS_RECHECK, FACTS_RECHECK);
    recheck.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut echo_tasks = JoinSet::new();
    echo.start(&facts, &mut echo_tasks);

    let result = async {
        loop {
            tokio::select! {
                _ = ticker.tick() => {
                    let mut metrics = serde_json::to_value(collector.collect().await)?;
                    sticky.omit_unchanged(&mut metrics);
                    send(ws, notify("report", metrics), remaining(last_frame)).await?;
                }
                _ = recheck.tick() => {
                    let fresh = collector.facts();
                    if fresh == facts {
                        continue;
                    }
                    send(ws, notify("hello", serde_json::to_value(&fresh)?), remaining(last_frame)).await?;
                    if fresh.ipv4 != facts.ipv4 || fresh.ipv6 != facts.ipv6 {
                        // Wait only for cancellation so the old echo cannot
                        // race the fresh addresses or the next session.
                        echo_tasks.shutdown().await;
                        echo.start(&fresh, &mut echo_tasks);
                    }
                    facts = fresh;
                }
                // Sleep to the frame deadline independently of the report cadence.
                _ = tokio::time::sleep(remaining(last_frame)) => {
                    return Err(anyhow!("no frame from the hub in {}s", HUB_SILENCE.as_secs()));
                }
                Some(msg) = result_rx.recv() => {
                    send(ws, msg, remaining(last_frame)).await?;
                }
                incoming = ws.next() => {
                    last_frame = Instant::now();
                    match incoming {
                        Some(Ok(Message::Text(text))) => {
                            if let Ok(rpc) = serde_json::from_str::<Rpc>(&text) {
                                match rpc.method.as_str() {
                                    "ping.tasks" => {
                                        if let Ok(tasks) = serde_json::from_value::<Vec<PingTask>>(rpc.params) {
                                            respawn_ping_tasks(&mut ping_tasks, tasks, &result_tx);
                                        }
                                    }
                                    "capabilities" => {
                                        if let Ok(caps) = serde_json::from_value::<Capabilities>(rpc.params) {
                                            sticky = Sticky::new(caps);
                                        }
                                    }
                                    _ => {}
                                }
                            }
                        }
                        Some(Ok(Message::Close(_))) => {
                            // Flush the queued close reply before any other report can run.
                            tokio::time::timeout(remaining(last_frame), ws.flush())
                                .await.context("close reply stalled")?.context("close reply")?;
                            return Ok(());
                        }
                        // Tungstenite queues its own pong when it reads a ping.
                        Some(Ok(_)) => {}
                        Some(Err(e)) => return Err(e.into()),
                        None => return Ok(()),
                    }
                }
            }
        }
    }
    .await;

    for (_, handle) in ping_tasks {
        handle.abort();
    }
    echo_tasks.shutdown().await;
    result
}

fn authorized(url: &str, token: &str) -> Result<Request> {
    let mut request = url.into_client_request()?;
    request
        .headers_mut()
        .insert("authorization", format!("Bearer {token}").parse().context("token is not header-safe")?);
    Ok(request)
}

struct EchoTarget<'a> {
    url: &'a str,
    token: &'a str,
    host: &'a str,
    port: u16,
    v6: bool,
}

impl EchoTarget<'_> {
    fn start(&self, facts: &Facts, tasks: &mut JoinSet<()>) {
        let v6 = self.v6;
        let local = if v6 { &facts.ipv6 } else { &facts.ipv4 };
        if local.parse::<IpAddr>().is_ok_and(|ip| ip.is_ipv6() == v6 && !collect::is_public(ip)) {
            let (url, token, host, port) =
                (self.url.to_owned(), self.token.to_owned(), self.host.to_owned(), self.port);
            tasks.spawn(async move { echo_exit(&url, &token, &host, port, v6).await });
        }
    }
}

const ECHO_DEADLINE: Duration = Duration::from_secs(15);
const ECHO_TRIES: u32 = 3;
const ECHO_RETRY: Duration = Duration::from_secs(30);

async fn echo_exit(url: &str, token: &str, host: &str, port: u16, v6: bool) {
    let family = if v6 { "IPv6" } else { "IPv4" };
    let mut last_error = String::new();
    for attempt in 1..=ECHO_TRIES {
        let error = match tokio::time::timeout(ECHO_DEADLINE, echo_once(url, token, host, port, v6)).await {
            Ok(Ok(())) => return,
            Ok(Err(e)) => {
                if let Some(WsError::Http(response)) = e.downcast_ref::<WsError>() {
                    eprintln!("hub echo over {family} refused exit discovery: HTTP {}", response.status());
                    return;
                }
                causes(&e)
            }
            Err(_) => format!("no answer in {}s", ECHO_DEADLINE.as_secs()),
        };
        if error != last_error {
            eprintln!("hub echo over {family} failed: {error}");
            last_error = error;
        }
        if attempt < ECHO_TRIES {
            tokio::time::sleep(ECHO_RETRY).await;
        }
    }
}

async fn echo_once(url: &str, token: &str, host: &str, port: u16, v6: bool) -> Result<()> {
    // The primary session can outlive the hub's DNS records. Look up the
    // other family on every attempt, inside the echo deadline.
    let addresses: Vec<_> = tokio::net::lookup_host((host, port))
        .await
        .with_context(|| format!("resolve {host}"))?
        .filter(|addr| addr.is_ipv6() == v6)
        .collect();
    if addresses.is_empty() {
        return Ok(());
    }
    let base = url.strip_suffix("/ws").context("server URL is not a session route")?;
    let request = authorized(&format!("{base}/echo"), token)?;
    let stream = connect_first(&addresses, TcpStream::connect).await.context("connect")?;
    tokio_tungstenite::client_async_tls_with_config(request, stream, None, None)
        .await
        .context("handshake")?;
    Ok(())
}

/// Opens the TCP connection to the hub, trying its addresses in turn.
///
/// A host whose IPv4 is private tries the hub's IPv4 addresses first. Its
/// public IPv4 exists only on the NAT in front of it, and the hub, which knows
/// no more than the address a connection arrives from, learns it only from a
/// connection made over v4. A public v6 needs no such route: it sits on the
/// interface and travels in the hello. Every other host keeps the resolver's
/// order.
async fn dial(host: &str, port: u16, prefer_v4: bool) -> Result<TcpStream> {
    let mut addrs: Vec<SocketAddr> =
        tokio::net::lookup_host((host, port)).await.with_context(|| format!("resolve {host}"))?.collect();
    if addrs.is_empty() {
        bail!("resolve {host}: no address");
    }
    if prefer_v4 {
        addrs.sort_by_key(|a| !a.is_ipv4());
    }
    connect_first(&addrs, TcpStream::connect).await.context("connect")
}

/// The first of `addrs` to accept, each but the last given [`DIAL_FALLBACK`].
/// Every failure is kept, so the log names which family failed and how.
async fn connect_first<T, F>(addrs: &[SocketAddr], connect: impl Fn(SocketAddr) -> F) -> Result<T>
where
    F: Future<Output = std::io::Result<T>>,
{
    let mut failures = Vec::new();
    for (i, &addr) in addrs.iter().enumerate() {
        let attempt = connect(addr);
        let result = if i + 1 < addrs.len() {
            tokio::time::timeout(DIAL_FALLBACK, attempt)
                .await
                .unwrap_or_else(|_| Err(std::io::ErrorKind::TimedOut.into()))
        } else {
            attempt.await
        };
        match result {
            Ok(stream) => return Ok(stream),
            Err(e) => failures.push(format!("{addr}: {e}")),
        }
    }
    if failures.is_empty() {
        bail!("no address");
    }
    bail!("{}", failures.join("; "))
}

/// Ceiling on concurrent probe loops.
///
/// A task serialises to about forty bytes, so one [`MAX_MESSAGE`] frame could
/// request some fifteen hundred; at the five-second interval floor that is
/// hundreds of outbound connects per second to hub-chosen addresses, which on
/// a shared VPS reads as a port scan and acts as an amplifier. A compromised
/// or merely buggy hub is within the threat model, so the list is bounded
/// rather than trusted.
const MAX_PING_TASKS: usize = 64;

/// Replaces the running probe loops with the hub's current task list, leaving
/// unchanged tasks in place so their timers survive a push.
fn respawn_ping_tasks(
    running: &mut Vec<(PingTask, tokio::task::JoinHandle<()>)>,
    mut wanted: Vec<PingTask>,
    tx: &mpsc::Sender<Message>,
) {
    if wanted.len() > MAX_PING_TASKS {
        // Silent truncation would leave no record of which probes run.
        eprintln!("hub asked for {} ping tasks, running {MAX_PING_TASKS}", wanted.len());
        wanted.truncate(MAX_PING_TASKS);
    }
    running.retain(|(task, handle)| {
        let keep =
            wanted.iter().any(|w| w.id == task.id && w.target == task.target && w.interval == task.interval);
        if !keep {
            handle.abort();
        }
        keep
    });
    for task in wanted {
        if running.iter().any(|(t, _)| t.id == task.id) {
            continue;
        }
        let (tx, spawned) = (tx.clone(), task.clone());
        let handle = tokio::spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_secs(spawned.interval.clamp(5, 3600)));
            // As with the report ticker, missed ticks must not fire back to
            // back: the default burst behaviour would turn one stalled
            // resolution into a rapid series of connects.
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            // Logged once per probe per session: a resolver that overruns does
            // so every round, and the resulting gap would otherwise be
            // unexplained.
            let mut said = false;
            loop {
                ticker.tick().await;
                let Some(latency) = tcp_ping(&spawned.target).await else {
                    if !std::mem::replace(&mut said, true) {
                        eprintln!(
                            "{}: name resolution runs past {}ms, so these rounds report no sample \
                             rather than a loss",
                            spawned.target,
                            HANDSHAKE_DEADLINE.as_millis()
                        );
                    }
                    continue;
                };
                let msg =
                    notify("ping.result", serde_json::json!({"task_id": spawned.id, "latency_ms": latency}));
                if tx.send(msg).await.is_err() {
                    return;
                }
            }
        });
        running.push((task, handle));
    }
}

/// Deadline for one handshake, deliberately under the kernel's first SYN
/// retransmit.
///
/// FreeBSD arms its initial SYN timer at one second, as Linux does. A longer
/// wait turns a dropped SYN into a late success, reporting the retransmit
/// timer plus the round trip as latency.
///
/// Cutting it short guarantees that every reading belongs to a handshake
/// completed on the first SYN, and that a dropped one becomes -1. The cost is
/// that a link whose genuine round trip exceeds this reads as unreachable.
const HANDSHAKE_DEADLINE: Duration = Duration::from_millis(900);

/// How many of a name's addresses one probe attempts.
///
/// Each dead address costs a [`HANDSHAKE_DEADLINE`], and a probe must not
/// outlast the five-second floor on its own interval.
const MAX_PING_ADDRS: usize = 3;

/// Round-trip time of a TCP handshake in milliseconds; -1 when no address
/// answered within [`HANDSHAKE_DEADLINE`], `None` when the name could not be
/// resolved in that time.
///
/// The two failure modes must stay distinct. -1 is the protocol's word for a
/// target that did not answer, and the hub folds every negative reading into a
/// bucket's packet loss, so returning it for a slow resolver would draw loss on
/// a link that dropped nothing. An overrun resolution is a sample not taken,
/// which is not a reading of zero.
///
/// The name is resolved before the clock starts: `TcpStream::connect` on a
/// hostname resolves first and connects second, which would fold resolver
/// latency into every sample.
async fn tcp_ping(target: &str) -> Option<i32> {
    // Bounded by the handshake deadline: a resolution slower than a connect is
    // useless as a latency sample, and `lookup_host` has no deadline of its own.
    //
    // This does not cancel the underlying `getaddrinfo`, which runs to
    // completion on a blocking thread; it only keeps this probe on cadence.
    let Ok(resolved) = tokio::time::timeout(HANDSHAKE_DEADLINE, tokio::net::lookup_host(target)).await else {
        return None;
    };
    // A resolution error is an unreachable target, which is what -1 reports.
    // Only the deadline above is ambiguous.
    let Ok(addresses) = resolved else { return Some(-1) };
    Some(handshake(addresses).await)
}

/// Round-trip time of the first address that completes a handshake.
///
/// The clock restarts on each address, so a dead one contributes nothing;
/// summing them would report the accumulated wait as latency.
///
/// Every failure advances to the next address, refusals included.
async fn handshake(addresses: impl Iterator<Item = std::net::SocketAddr>) -> i32 {
    for address in addresses.take(MAX_PING_ADDRS) {
        let started = std::time::Instant::now();
        if let Ok(Ok(_)) = tokio::time::timeout(HANDSHAKE_DEADLINE, TcpStream::connect(address)).await {
            return started.elapsed().as_millis().min(i32::MAX as u128) as i32;
        }
    }
    -1
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn notification(
        ws: &mut WebSocketStream<impl AsyncRead + AsyncWrite + Unpin>,
        method: &str,
    ) -> serde_json::Value {
        let text = ws.next().await.unwrap().unwrap().into_text().unwrap();
        let message: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(message["method"], method);
        message["params"].clone()
    }

    #[tokio::test(start_paused = true)]
    async fn hello_refreshes_changed_facts_at_sixty_seconds() {
        use tokio_tungstenite::tungstenite::protocol::Role;

        let (client_io, hub_io) = tokio::io::duplex(4096);
        let mut client = WebSocketStream::from_raw_socket(client_io, Role::Client, None).await;
        let mut hub = WebSocketStream::from_raw_socket(hub_io, Role::Server, None).await;
        let mut collector = Collector::new(collect::Ifaces::parse("").unwrap());
        let mut facts = collector.facts();
        let hostname = facts.hostname.clone();
        facts.hostname.push_str("-initial");
        let first_hostname = facts.hostname.clone();
        let check = async {
            let initial = notification(&mut hub, "hello").await;
            assert_eq!(initial["hostname"], first_hostname);
            let hello_at = Instant::now();
            notification(&mut hub, "report").await;
            assert_eq!(hello_at.elapsed(), Duration::from_secs(1));
            let refresh = notification(&mut hub, "hello").await;
            assert_eq!(hello_at.elapsed(), Duration::from_secs(60));
            assert_eq!(refresh["hostname"], hostname);
            for field in ["mem_total", "swap_total", "disk_total"] {
                assert!(refresh.get(field).is_none());
            }
            hub.send(notify("capabilities", serde_json::json!({}))).await.unwrap();
            assert!(tokio::time::timeout(Duration::from_secs(61), hub.next()).await.is_err());
            hub.close(None).await.unwrap();
            let _ = hub.next().await;
        };
        let echo = EchoTarget {
            url: "ws://127.0.0.1/api/agent/ws",
            token: "test-token",
            host: "127.0.0.1",
            port: 80,
            v6: true,
        };
        let agent = report_session(&mut client, &mut collector, 3600, facts, echo, Instant::now());
        tokio::time::timeout(Duration::from_secs(130), async {
            let (result, ()) = tokio::join!(agent, check);
            result.unwrap();
        })
        .await
        .expect("facts refresh did not finish");
    }

    #[test]
    fn notifications_carry_only_method_and_params() {
        let text = notify("report", serde_json::json!({"cpu": 1.25})).into_text().unwrap();
        let message: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(message, serde_json::json!({"method": "report", "params": {"cpu": 1.25}}));
    }

    #[tokio::test]
    async fn each_connection_reports_in_full_until_the_hub_can_fill_unchanged_fields() {
        let mut collector = Collector::new(collect::Ifaces::parse("").unwrap());
        for with_capabilities in [true, false] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let url = ws_url(&format!("http://{}", listener.local_addr().unwrap()), false).unwrap();
            let hub = async {
                let (stream, _) = listener.accept().await.unwrap();
                let mut ws = tokio_tungstenite::accept_async(stream).await.unwrap();
                if with_capabilities {
                    let caps = serde_json::json!({"sticky": ["iface", "iface", "cpu"]});
                    ws.send(notify("capabilities", caps)).await.unwrap();
                }
                let hello = notification(&mut ws, "hello").await;
                for field in ["mem_total", "swap_total", "disk_total"] {
                    assert!(hello[field].is_u64(), "missing initial capacity {field}");
                }
                let first = notification(&mut ws, "report").await;
                for field in ["boot_id", "iface", "mem_total", "swap_total", "disk_total", "cpu"] {
                    assert!(first.get(field).is_some(), "missing first-report field {field}");
                }
                let second = notification(&mut ws, "report").await;
                assert_eq!(second.get("iface").is_none(), with_capabilities);
                assert!(second["cpu"].is_number());
                assert!(second["mem_total"].is_u64());
                ws.close(None).await.unwrap();
                let _ = ws.next().await;
            };
            let mut connected = None;
            tokio::time::timeout(Duration::from_secs(8), async {
                let (result, ()) =
                    tokio::join!(session(&url, "test-token", &mut collector, 1, &mut connected), hub);
                result.unwrap();
            })
            .await
            .expect("loopback exchange did not finish");
        }
    }

    #[test]
    fn reports_keep_live_metrics_and_resend_sticky_changes() {
        let caps = serde_json::from_value(serde_json::json!({"sticky": [
            "boot_id", "iface", "mem_total", "swap_total", "disk_total", "disk_total", "cpu", "load",
            "net_rx_total"
        ]}))
        .unwrap();
        let mut sticky = Sticky::new(caps);
        let live = serde_json::json!({"cpu": 1.25, "load": [0.25, 0.5, 0.75], "net_rx_total": 9});
        let full = serde_json::json!({
            "boot_id": "boot", "iface": "em0", "mem_total": 1, "swap_total": 2, "disk_total": 3,
            "cpu": 1.25, "load": [0.25, 0.5, 0.75], "net_rx_total": 9
        });
        let mut first = full.clone();
        sticky.omit_unchanged(&mut first);
        assert_eq!(first, full);

        let mut same = full.clone();
        sticky.omit_unchanged(&mut same);
        assert_eq!(same, live);

        let mut changed = full;
        changed["boot_id"] = "next".into();
        changed["disk_total"] = 4.into();
        let mut delta = changed.clone();
        sticky.omit_unchanged(&mut delta);
        let mut expected = live.clone();
        expected["boot_id"] = "next".into();
        expected["disk_total"] = 4.into();
        assert_eq!(delta, expected);
        sticky.omit_unchanged(&mut changed);
        assert_eq!(changed, live);
    }

    #[tokio::test]
    async fn reports_continue_if_the_echo_route_is_missing_or_stalls() {
        use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
        use tokio_tungstenite::tungstenite::protocol::Role;

        // Use an in-memory primary session. The alternate-family connection
        // still exercises the resolver and a real loopback socket.
        let echo_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = echo_listener.local_addr().unwrap();
        let authority = format!("localhost:{}", addr.port());
        let url = ws_url(&format!("http://{authority}/prefix"), false).unwrap();
        let token = "test-token";
        for missing_route in [true, false] {
            let (client_io, hub_io) = tokio::io::duplex(4096);
            let mut client = WebSocketStream::from_raw_socket(client_io, Role::Client, None).await;
            let mut server = WebSocketStream::from_raw_socket(hub_io, Role::Server, None).await;
            let agent = async {
                let mut collector = Collector::new(collect::Ifaces::parse("").unwrap());
                let mut facts = collector.facts();
                facts.ipv4 = "10.0.0.5".into();
                let echo = EchoTarget { url: &url, token, host: "localhost", port: addr.port(), v6: false };
                report_session(&mut client, &mut collector, 1, facts, echo, Instant::now()).await
            };
            let hub = async {
                let hello = notification(&mut server, "hello").await;
                assert_eq!(hello["ipv4"], "10.0.0.5");
                let (socket, peer) = echo_listener.accept().await.unwrap();
                assert!(peer.is_ipv4());
                let mut socket = BufReader::new(socket);
                let mut request = String::new();
                while !request.ends_with("\r\n\r\n") {
                    assert_ne!(socket.read_line(&mut request).await.unwrap(), 0);
                }
                assert!(request.starts_with("GET /prefix/api/agent/echo HTTP/1.1\r\n"));
                for (header, expected) in
                    [("host", authority.as_str()), ("authorization", "Bearer test-token")]
                {
                    assert!(request
                        .lines()
                        .filter_map(|line| line.split_once(':'))
                        .any(|(name, value)| name.eq_ignore_ascii_case(header) && value.trim() == expected));
                }
                if missing_route {
                    socket
                        .get_mut()
                        .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n")
                        .await
                        .unwrap();
                }
                assert!(notification(&mut server, "report").await["cpu"].is_number());
                server.close(None).await.unwrap();
                let _ = server.next().await;
                // An open echo socket must close with its primary connection,
                // within the test budget and before the echo deadline itself.
                assert_eq!(socket.read(&mut [0]).await.unwrap(), 0);
            };
            tokio::time::timeout(Duration::from_secs(8), async {
                let (result, ()) = tokio::join!(agent, hub);
                result.unwrap();
            })
            .await
            .expect("the session and its echo did not finish together");
        }
    }

    #[test]
    fn a_hub_restart_costs_a_second_while_an_unreachable_one_still_backs_off() {
        // Nothing on the other end: double to the ceiling and hold. Zero is
        // what the caller passes for a connect that never completed, so a
        // stalled attempt cannot be credited as a session that ran.
        let mut wait = 0;
        let climb: Vec<u64> = (0..8)
            .map(|_| {
                wait = reconnect_wait(wait, Duration::ZERO);
                wait
            })
            .collect();
        assert_eq!(climb, [1, 2, 4, 8, 16, 32, 60, 60]);

        // A session that ran resets the wait however high it had climbed:
        // the hub-restart case.
        assert_eq!(reconnect_wait(60, Duration::from_secs(3600)), 1);
        // Connected but dropped too early to prove anything: still a retreat.
        assert_eq!(reconnect_wait(4, Duration::from_secs(29)), 8);
    }

    #[test]
    fn transport_errors_keep_context_and_print_each_cause_once() {
        let source = std::io::Error::from(std::io::ErrorKind::ConnectionReset);
        let cause = source.to_string();
        let error = anyhow::Error::new(WsError::Io(source)).context("write");
        let line = causes(&error);
        assert!(line.starts_with("write: "), "{line}");
        assert_eq!(line.matches(&cause).count(), 1, "{line}");
    }

    #[test]
    fn ws_url_upgrades_scheme_and_refuses_plaintext_to_remote() {
        assert_eq!(ws_url("https://hub.example.com/", false).unwrap(), "wss://hub.example.com/api/agent/ws");
        assert_eq!(
            ws_url("Https://hub.example.com/prefix/", false).unwrap(),
            "wss://hub.example.com/prefix/api/agent/ws"
        );
        assert_eq!(ws_url("wS://LOCALHOST:28080", false).unwrap(), "ws://LOCALHOST:28080/api/agent/ws");
        assert_eq!(ws_url("WSS://hub.example.com", true).unwrap(), "wss://hub.example.com/api/agent/ws");
        assert!(ws_url("HtTp://hub.example.com", false).is_err());
        assert_eq!(ws_url("http://127.0.0.1:28080", false).unwrap(), "ws://127.0.0.1:28080/api/agent/ws");
        // A bare host defaults to TLS rather than leaking the token.
        assert!(ws_url("hub.example.com", false).unwrap().starts_with("wss://"));
        assert!(ws_url("http://hub.example.com", false).is_err());
        // Bracketed IPv6 loopback is not remote.
        assert_eq!(ws_url("http://[::1]:28080", false).unwrap(), "ws://[::1]:28080/api/agent/ws");
        assert_eq!(ws_url("http://localhost:28080", false).unwrap(), "ws://localhost:28080/api/agent/ws");
        // A name that merely begins like the loopback net belongs to someone
        // else: the host is parsed, not prefix-matched.
        assert!(ws_url("http://127.attacker.example/", false).is_err());
        // Fail closed: a mapped literal is not read as loopback either.
        assert!(ws_url("http://[::ffff:127.0.0.1]:28080", false).is_err());
        // Userinfo places a loopback address where the host check looks and
        // another name where the socket goes; http::Uri resolves this authority's
        // host to evil.example.com. --insecure skips the plaintext refusal, so the
        // check cannot live inside it.
        assert!(ws_url("http://127.0.0.1:28080@evil.example.com/", false).is_err());
        assert!(ws_url("http://127.0.0.1:28080@evil.example.com/", true).is_err());
        assert!(ws_url("https://hub.example.com@evil.example.com/", false).is_err());
        // No token anywhere in the URL; it travels in a header.
        assert!(!ws_url("https://hub.example.com", false).unwrap().contains("token"));
    }

    /// `--insecure` covers a hub reached at ip:port with no TLS: it permits the
    /// plaintext hop and suppresses the bare-host TLS upgrade, which would
    /// otherwise dial wss:// at a port that cannot answer.
    #[test]
    fn insecure_allows_plaintext_to_a_remote_hub_and_stops_upgrading_bare_hosts() {
        assert_eq!(
            ws_url("http://203.0.113.10:28080", true).unwrap(),
            "ws://203.0.113.10:28080/api/agent/ws"
        );
        assert_eq!(ws_url("203.0.113.10:28080", true).unwrap(), "ws://203.0.113.10:28080/api/agent/ws");
        // An explicit https:// hub stays on TLS: the flag permits plaintext
        // rather than forcing it.
        assert_eq!(ws_url("https://hub.example.com", true).unwrap(), "wss://hub.example.com/api/agent/ws");
    }

    #[tokio::test]
    async fn tcp_ping_measures_success_and_reports_failure() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { while listener.accept().await.is_ok() {} });
        // A loopback handshake completes within a millisecond, so this reads 0
        // either way; what it pins is the contract that reachable is
        // non-negative and unreachable is -1.
        assert!(tcp_ping(&addr.to_string()).await.unwrap() >= 0);
        assert_eq!(tcp_ping("127.0.0.1:1").await, Some(-1), "nothing is listening there");
        // A failed resolution is an unreachable target, not a missing sample.
        // std rejects this port before the resolver is reached, so the
        // assertion needs no network.
        assert_eq!(tcp_ping("127.0.0.1:99999").await, Some(-1), "an unresolvable target is unreachable");

        // First address dead: a dual-stack target on a host whose v6 goes
        // nowhere. The probe advances rather than reporting it unreachable.
        let dead: std::net::SocketAddr = "127.0.0.1:1".parse().unwrap();
        assert!(handshake([dead, addr].into_iter()).await >= 0, "a dead address must not end the probe");
        assert_eq!(handshake([dead, dead].into_iter()).await, -1, "every address failed");
        // Past the ceiling the remainder are skipped; a long address list
        // would otherwise hold a probe past its own interval.
        assert_eq!(
            handshake([dead, dead, dead, addr].into_iter()).await,
            -1,
            "a fourth address is not tried"
        );
    }

    /// Model a dropped SYN and a slow final address at the TCP boundary.
    #[tokio::test(start_paused = true)]
    async fn a_black_holed_address_gives_way_to_the_next_within_the_fallback() {
        let stalled: SocketAddr = "[::1]:28080".parse().unwrap();
        let live: SocketAddr = "127.0.0.1:28080".parse().unwrap();
        let slow = DIAL_FALLBACK + Duration::from_secs(1);
        let started = Instant::now();
        let selected = connect_first(&[stalled, live], |addr| async move {
            if addr == stalled {
                std::future::pending().await
            } else {
                tokio::time::sleep(slow).await;
                Ok(addr)
            }
        })
        .await
        .unwrap();
        assert_eq!(selected, live);
        assert_eq!(started.elapsed(), DIAL_FALLBACK + slow);

        let error = connect_first(&[stalled, live], |addr| async move {
            if addr == stalled {
                std::future::pending::<std::io::Result<()>>().await
            } else {
                Err(std::io::ErrorKind::ConnectionRefused.into())
            }
        })
        .await
        .unwrap_err()
        .to_string();
        assert!(error.contains(&format!("{stalled}: timed out")), "{error}");
        assert!(error.contains(&format!("{live}: connection refused")), "{error}");
    }

    /// Where `localhost` resolves to ::1 before 127.0.0.1, only the preference
    /// can land this connect on v4. Elsewhere -- no v6 loopback, or a resolver
    /// ordering v4 first -- the preference is not observable and the test says
    /// so rather than failing.
    #[tokio::test]
    async fn a_host_behind_nat_dials_the_hubs_v4_first() {
        let v4 = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = v4.local_addr().unwrap().port();
        let Ok(_v6) = std::net::TcpListener::bind(("::1", port)) else {
            return eprintln!("skipped: no IPv6 loopback");
        };
        if !dial("localhost", port, false).await.unwrap().peer_addr().unwrap().is_ipv6() {
            return eprintln!("skipped: the resolver lists 127.0.0.1 first");
        }
        assert!(dial("localhost", port, true).await.unwrap().peer_addr().unwrap().is_ipv4());
        assert!(
            dial("::1", port, true).await.unwrap().peer_addr().unwrap().is_ipv6(),
            "a literal is dialed as given"
        );
    }

    /// The deadline must stay under the kernel's first SYN retransmit, or a
    /// dropped SYN returns as roughly 1200ms of apparent latency -- the 1s timer
    /// plus the round trip. Such readings cluster at 1200ms and 3200ms, the
    /// signature of a retransmit rather than a slow link.
    #[test]
    fn the_handshake_deadline_stays_under_the_kernels_syn_timer() {
        assert!(
            HANDSHAKE_DEADLINE < Duration::from_secs(1),
            "a deadline at or past the 1s initial RTO lets retransmits be reported as latency"
        );
    }

    /// The hub pings every 30s and drops an agent silent for 120s. Both ends of
    /// this window are load-bearing and neither is visible from this file.
    ///
    /// The bound holds only because the watchdog sleeps to a deadline and each
    /// write draws from what remains of that same deadline; the two structures
    /// enforcing that are asserted separately below.
    #[test]
    fn the_agent_gives_up_on_a_silent_hub_before_the_hub_gives_up_on_it() {
        assert!(
            HUB_SILENCE < Duration::from_secs(120),
            "past the hub's own timeout the agent stops being what recovers the connection"
        );
        assert!(HUB_SILENCE > Duration::from_secs(60), "two lost heartbeats are a blip, not a dead link");
    }

    /// A sink that never accepts: the socket whose peer has stopped reading,
    /// which is the case the write deadline exists for.
    struct NeverDrains;

    impl Sink<Message> for NeverDrains {
        type Error = WsError;

        fn poll_ready(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Result<(), WsError>> {
            std::task::Poll::Pending
        }

        fn start_send(self: std::pin::Pin<&mut Self>, _: Message) -> Result<(), WsError> {
            unreachable!("never ready")
        }

        fn poll_flush(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Result<(), WsError>> {
            std::task::Poll::Pending
        }

        fn poll_close(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Result<(), WsError>> {
            std::task::Poll::Pending
        }
    }

    /// Every write draws from one clock started at the handshake, so a session
    /// gives up exactly HUB_SILENCE after its last sign of life regardless of
    /// how many writes stalled in between. The hello is the first such write.
    #[tokio::test(start_paused = true)]
    async fn a_slow_hello_cannot_push_the_give_up_point_past_the_hubs_own_timeout() {
        let handshake = Instant::now();
        assert_eq!(remaining(handshake), HUB_SILENCE, "the first write gets the whole budget");

        // A stalled hello must fail at the budget it was handed, not one of
        // its own.
        assert!(send(&mut NeverDrains, notify("hello", serde_json::json!({})), remaining(handshake))
            .await
            .is_err());
        assert_eq!(handshake.elapsed(), HUB_SILENCE, "the stall costs the budget, no more");

        // Afterwards the give-up moment stays at last_frame + HUB_SILENCE:
        // spent plus remaining is always that one window.
        for spent in [0, 30, 89, 90, 200] {
            let last_frame = Instant::now();
            tokio::time::advance(Duration::from_secs(spent)).await;
            assert_eq!(
                last_frame.elapsed() + remaining(last_frame),
                HUB_SILENCE.max(last_frame.elapsed()),
                "{spent}s in, the budget must not push the deadline out"
            );
        }
    }

    #[test]
    fn ping_tasks_keep_their_timers_unless_the_task_changed() {
        // The runtime flavour the binary uses.
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let _g = rt.enter();
        let (tx, _rx) = mpsc::channel(8);
        let mut running = Vec::new();
        let task = |id, target: &str, interval| PingTask { id, target: target.into(), interval };

        respawn_ping_tasks(&mut running, vec![task(1, "127.0.0.1:1", 60), task(2, "127.0.0.1:2", 60)], &tx);
        assert_eq!(running.len(), 2);
        let (first, second) = (running[0].1.id(), running[1].1.id());

        // Task 1 unchanged, task 2 retargeted, task 3 added.
        respawn_ping_tasks(
            &mut running,
            vec![task(1, "127.0.0.1:1", 60), task(2, "127.0.0.1:3", 60), task(3, "127.0.0.1:4", 60)],
            &tx,
        );
        assert_eq!(running.len(), 3);
        assert_eq!(running[0].1.id(), first, "unchanged task must not be restarted");
        // A task whose target changed must be torn down, or it keeps probing
        // the old address.
        assert_ne!(running[1].1.id(), second, "a retargeted task must be restarted");

        // Interval 0 must not take the probe down: tokio's interval panics on
        // a zero period, and a panicked task stops reporting silently.
        respawn_ping_tasks(&mut running, vec![task(9, "127.0.0.1:5", 0)], &tx);
        rt.block_on(async { tokio::time::sleep(Duration::from_millis(50)).await });
        assert!(!running[0].1.is_finished(), "a zero interval must be clamped, not panic the probe");

        // One 64 KiB frame could carry some fifteen hundred of these; the
        // agent enforces its own ceiling rather than trusting the count.
        let flood = (0..500).map(|id| task(id, "127.0.0.1:6", 60)).collect();
        respawn_ping_tasks(&mut running, flood, &tx);
        assert_eq!(running.len(), MAX_PING_TASKS, "the hub does not choose how many probes run");
    }

    #[tokio::test(start_paused = true)]
    async fn only_the_first_sixty_four_assigned_probes_send_results() {
        let (tx, mut rx) = mpsc::channel(64);
        let mut running = Vec::new();
        let tasks =
            (0..70).map(|id| PingTask { id, target: "127.0.0.1:65536".into(), interval: 60 }).collect();
        respawn_ping_tasks(&mut running, tasks, &tx);

        let ids = tokio::time::timeout(Duration::from_secs(1), async {
            let mut ids = Vec::new();
            for _ in 0..64 {
                let text = rx.recv().await.unwrap().into_text().unwrap();
                let message: serde_json::Value = serde_json::from_str(&text).unwrap();
                assert_eq!(message["method"], "ping.result");
                assert_eq!(message["params"]["latency_ms"], -1);
                ids.push(message["params"]["task_id"].as_i64().unwrap());
            }
            assert!(tokio::time::timeout(Duration::from_millis(100), rx.recv()).await.is_err());
            ids.sort_unstable();
            ids
        })
        .await
        .expect("a full list must produce one result per probe");
        for (_, handle) in running {
            handle.abort();
        }
        assert_eq!(ids, (0..64).collect::<Vec<_>>());
    }
}
