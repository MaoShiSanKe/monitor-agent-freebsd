//! Assembles FreeBSD metrics and keeps the CPU and traffic sampling baselines.

mod disk;
mod net;
mod system;

use std::net::IpAddr;
use std::time::Instant;

use serde::Serialize;

#[derive(Serialize, Debug, Clone, PartialEq)]
pub struct Facts {
    pub hostname: String,
    pub os: String,
    pub kernel: String,
    pub arch: String,
    pub virt: String,
    pub cpu_name: String,
    pub cpu_cores: u32,
    pub agent_version: String,
    /// The host's own addresses, with public addresses preferred.
    pub ipv4: String,
    pub ipv6: String,
}

#[derive(Serialize, Debug, Clone, Default, PartialEq)]
pub struct Metrics {
    /// Names the span over which `net_rx_total` and `net_tx_total` readings
    /// are comparable. The hub re-baselines when the counted links change.
    pub boot_id: String,
    /// The `--iface` this agent runs with, empty for the default rules. Shown
    /// by the panel.
    pub iface: String,
    pub uptime: u64,
    #[serde(serialize_with = "hundredths")]
    pub cpu: f32,
    #[serde(serialize_with = "hundredths_each")]
    pub load: [f32; 3],
    pub mem_total: u64,
    pub mem_used: u64,
    pub swap_total: u64,
    pub swap_used: u64,
    pub disk_total: u64,
    pub disk_used: u64,
    /// Kernel lifetime byte counters. The hub owns the persistent totals.
    pub net_rx_total: u64,
    pub net_tx_total: u64,
    pub net_rx: u64,
    pub net_tx: u64,
    pub tcp: u32,
    pub udp: u32,
    pub procs: u32,
}

fn round2(value: f32) -> f64 {
    (f64::from(value) * 100.0).round() / 100.0
}

fn hundredths<S: serde::Serializer>(value: &f32, serializer: S) -> Result<S::Ok, S::Error> {
    serializer.serialize_f64(round2(*value))
}

fn hundredths_each<S: serde::Serializer>(values: &[f32; 3], serializer: S) -> Result<S::Ok, S::Error> {
    values.map(round2).serialize(serializer)
}

/// The traffic filter set by `--iface`: full interface names separated by
/// commas.
///
/// A plain entry makes the list the whole answer: nothing unlisted is counted.
/// Only the machine's owner knows which port carries the counted traffic. A
/// listed name is counted whatever the built-in rules say. An entry starting
/// with `-` removes that interface from what is counted otherwise. Exclusions
/// win over inclusions.
#[derive(Default)]
pub struct Ifaces {
    spec: String,
    only: Vec<String>,
    skip: Vec<String>,
}

impl Ifaces {
    pub fn parse(spec: &str) -> Result<Self, String> {
        let entries: Vec<&str> = spec.split(',').map(str::trim).filter(|e| !e.is_empty()).collect();
        let mut ifaces = Self { spec: entries.join(","), ..Self::default() };
        for entry in entries {
            let (list, name) = match entry.strip_prefix('-') {
                Some(name) => (&mut ifaces.skip, name),
                None => (&mut ifaces.only, entry),
            };
            if name.is_empty() || name.starts_with('-') || name.contains(char::is_whitespace) {
                return Err(format!(
                    "--iface: {entry:?} is not an interface name; give full names separated by commas"
                ));
            }
            list.push(name.to_owned());
        }
        Ok(ifaces)
    }

    fn counts(&self, name: &str, default_count: bool) -> bool {
        if self.skip.iter().any(|n| n == name) {
            return false;
        }
        if !self.only.is_empty() {
            return self.only.iter().any(|n| n == name);
        }
        default_count
    }
}

/// Preserve the original FNV-1a digest (sorted names separated by a newline).
fn interface_digest(sorted: &[net::Interface]) -> u64 {
    let mut digest = 0xcbf2_9ce4_8422_2325u64;
    let step = |hash: u64, byte: u8| (hash ^ u64::from(byte)).wrapping_mul(0x0100_0000_01b3);
    for (i, iface) in sorted.iter().enumerate() {
        if i != 0 {
            digest = step(digest, b'\n');
        }
        digest = iface.name.bytes().fold(digest, step);
    }
    digest
}

struct Traffic {
    boot: String,
    id: String,
    generation: u64,
    previous: Vec<net::Interface>,
    sampled_at: Option<Instant>,
    totals: (u64, u64),
    rates: (u64, u64),
}

impl Traffic {
    fn new(boot: String) -> Self {
        let id = format!("{boot}/{:016x}", interface_digest(&[]));
        Self {
            boot,
            id,
            generation: 0,
            previous: Vec::new(),
            sampled_at: None,
            totals: (0, 0),
            rates: (0, 0),
        }
    }

    fn observe(&mut self, sample: Option<Vec<net::Interface>>, now: Instant) {
        self.rates = (0, 0);
        let Some(mut current) = sample else { return };
        current.sort_unstable_by(|a, b| a.name.cmp(&b.name));
        let same_set = current.iter().map(|i| &i.name).eq(self.previous.iter().map(|i| &i.name));
        let mut reset = false;
        let mut totals = (0u64, 0u64);
        let mut delta = (0u64, 0u64);
        for iface in &current {
            totals.0 = totals.0.saturating_add(iface.rx);
            totals.1 = totals.1.saturating_add(iface.tx);
            let Ok(index) = self.previous.binary_search_by(|old| old.name.cmp(&iface.name)) else {
                continue;
            };
            let old = &self.previous[index];
            if old.index != iface.index
                || old.counter_epoch != iface.counter_epoch
                || iface.rx < old.rx
                || iface.tx < old.tx
            {
                reset = true;
                continue;
            }
            delta.0 = delta.0.saturating_add(iface.rx - old.rx);
            delta.1 = delta.1.saturating_add(iface.tx - old.tx);
        }
        if reset {
            self.generation = self.generation.wrapping_add(1);
        }
        if reset || !same_set {
            let digest = interface_digest(&current);
            self.id = if self.generation == 0 {
                format!("{}/{digest:016x}", self.boot)
            } else {
                format!("{}/{digest:016x}-{}", self.boot, self.generation)
            };
        }
        if let Some(elapsed) =
            self.sampled_at.map(|prev| now.saturating_duration_since(prev)).filter(|d| !d.is_zero())
        {
            let secs = elapsed.as_secs_f64();
            self.rates = ((delta.0 as f64 / secs) as u64, (delta.1 as f64 / secs) as u64);
        }
        self.totals = totals;
        self.sampled_at = Some(now);
        self.previous = current;
    }
}

pub struct Collector {
    ifaces: Ifaces,
    prev_cpu: Option<(u64, u64)>,
    network: net::Network,
    traffic: Traffic,
    disk: disk::Disk,
    counts: system::Counts,
    memory: (u64, u64),
    swap: (u64, u64),
    visible_counts: [u32; 3],
    warned: [bool; 7],
}

impl Collector {
    pub fn new(ifaces: Ifaces) -> Self {
        Self {
            ifaces,
            prev_cpu: None,
            network: net::Network::default(),
            traffic: Traffic::new(system::boot_id()),
            disk: disk::Disk::default(),
            counts: system::Counts::default(),
            memory: (0, 0),
            swap: (0, 0),
            visible_counts: [0; 3],
            warned: [false; 7],
        }
    }

    pub fn counted_ifaces(&mut self) -> Vec<String> {
        self.network.counted(&self.ifaces).unwrap_or_default().into_iter().map(|iface| iface.name).collect()
    }

    pub fn facts(&self) -> Facts {
        system::facts()
    }

    pub async fn capacities(&mut self) -> [(&'static str, u64); 3] {
        self.sample_memory();
        let (disk_total, _) = self.disk.initial().await;
        [("mem_total", self.memory.0), ("swap_total", self.swap.0), ("disk_total", disk_total)]
    }

    /// Refresh just the counters needed to measure the first reporting interval.
    pub fn prime(&mut self) {
        self.cpu_percent();
        self.sample_traffic();
    }

    pub async fn collect(&mut self) -> Metrics {
        self.sample_memory();
        self.sample_traffic();
        let (disk_total, disk_used) = self.disk.sample().await;
        for (i, (value, name)) in self.counts.read().into_iter().zip(["TCP", "UDP", "process"]).enumerate() {
            if let Some(count) = reading(value, name, &mut self.warned[4 + i]) {
                self.visible_counts[i] = count;
            }
        }
        Metrics {
            boot_id: self.traffic.id.clone(),
            iface: self.ifaces.spec.clone(),
            uptime: system::uptime(),
            cpu: self.cpu_percent(),
            load: system::load(),
            mem_total: self.memory.0,
            mem_used: self.memory.1,
            swap_total: self.swap.0,
            swap_used: self.swap.1,
            disk_total,
            disk_used,
            net_rx_total: self.traffic.totals.0,
            net_tx_total: self.traffic.totals.1,
            net_rx: self.traffic.rates.0,
            net_tx: self.traffic.rates.1,
            tcp: self.visible_counts[0],
            udp: self.visible_counts[1],
            procs: self.visible_counts[2],
        }
    }

    fn sample_memory(&mut self) {
        if let Some(usage) = reading(system::memory(), "memory", &mut self.warned[0]) {
            self.memory = usage;
        }
        if let Some(usage) = reading(system::swap(), "swap", &mut self.warned[1]) {
            self.swap = usage;
        }
    }

    fn sample_traffic(&mut self) {
        let snapshot = self.network.counted(&self.ifaces);
        self.traffic.observe(reading(snapshot, "network", &mut self.warned[2]), Instant::now());
    }

    fn cpu_percent(&mut self) -> f32 {
        let Some(now) = reading(system::cpu_times(), "CPU", &mut self.warned[3]) else {
            return 0.0;
        };
        self.prev_cpu.replace(now).map_or(0.0, |prev| busy_percent(prev, now))
    }
}

fn reading<T>(sample: Option<T>, name: &str, warned: &mut bool) -> Option<T> {
    if sample.is_none() && !*warned {
        *warned = true;
        eprintln!("{name} counters could not be read with the current FreeBSD permissions or kernel ABI");
    }
    sample
}

fn busy_percent(prev: (u64, u64), now: (u64, u64)) -> f32 {
    let total = now.0.saturating_sub(prev.0);
    if total == 0 {
        return 0.0;
    }
    let idle = now.1.saturating_sub(prev.1);
    total.saturating_sub(idle) as f32 / total as f32 * 100.0
}

/// Same address ranges as the hub, which rechecks the advertised addresses.
pub fn is_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, c, _] = v4.octets();
            !(v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || a == 0
                || a >= 224
                || (a == 100 && b & 0xc0 == 64)
                || (a == 192 && b == 0 && c == 0)
                || (a == 198 && b & 0xfe == 18))
        }
        IpAddr::V6(v6) => v6.segments()[0] & 0xe000 == 0x2000,
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    fn iface(name: &str, index: u16, rx: u64, tx: u64) -> net::Interface {
        net::Interface { name: name.into(), index, counter_epoch: 0, rx, tx }
    }

    #[test]
    fn busy_percent_uses_deltas_and_handles_a_reset() {
        assert_eq!(busy_percent((1000, 925), (1100, 950)), 75.0);
        assert_eq!(busy_percent((1000, 925), (1100, 1025)), 0.0);
        assert_eq!(busy_percent((1000, 925), (500, 400)), 0.0);
    }

    #[test]
    fn iface_rules_validate_names_and_prioritize_exclusions() {
        assert!(Ifaces::parse("--x").is_err());
        assert!(Ifaces::parse("a b").is_err());
        let default = Ifaces::parse(",").unwrap();
        assert!(default.counts("em0", true));
        assert!(!default.counts("tun0", false));
        let overrides = Ifaces::parse(" bridge0,em0, -em0 ").unwrap();
        assert_eq!(overrides.spec, "bridge0,em0,-em0");
        assert!(overrides.counts("bridge0", false));
        assert!(!overrides.counts("em0", true));
        assert!(!overrides.counts("vtnet0", true));
    }

    #[test]
    fn traffic_keeps_the_legacy_epoch_until_the_counter_span_changes() {
        let mut traffic = Traffic::new(String::from("1234"));
        let start = Instant::now();
        traffic.observe(Some(vec![iface("igb0", 4, 1000, 100), iface("em0", 5, 100, 100)]), start);
        let initial = traffic.id.clone();
        let legacy_digest = "em0\nigb0"
            .bytes()
            .fold(0xcbf2_9ce4_8422_2325u64, |h, b| (h ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3));
        assert_eq!(initial, format!("1234/{legacy_digest:016x}"));
        assert_eq!(traffic.rates, (0, 0));
        assert_eq!(traffic.totals, (1100, 200));

        traffic.observe(None, start + Duration::from_secs(1));
        assert_eq!(traffic.id, initial);
        assert_eq!(traffic.totals, (1100, 200));
        traffic.observe(
            Some(vec![iface("em0", 5, 108, 110), iface("igb0", 4, 1002, 100)]),
            start + Duration::from_secs(2),
        );
        assert_eq!(traffic.id, initial);
        assert_eq!(traffic.rates, (5, 5));

        // The aggregate counters increased, but em0 has a new ifindex and
        // must start a new span so the hub does not subtract the old sum.
        traffic.observe(
            Some(vec![iface("igb0", 4, 1402, 300), iface("em0", 7, 200, 200)]),
            start + Duration::from_secs(3),
        );
        assert_ne!(traffic.id, initial);
        assert_eq!(traffic.rates, (400, 200));
        let recreated = traffic.id.clone();
        traffic.observe(Some(vec![iface("igb0", 4, 1403, 301)]), start + Duration::from_secs(4));
        assert_ne!(traffic.id, recreated);
        let removed = traffic.id.clone();
        traffic.observe(Some(vec![iface("igb0", 4, 1, 1)]), start + Duration::from_secs(5));
        assert_ne!(traffic.id, removed);
        assert!(traffic.id.starts_with("1234/"));
        assert_eq!(traffic.rates, (0, 0));
    }

    #[test]
    fn cpu_and_load_are_compact_without_rounding_byte_counts() {
        let metrics =
            Metrics { cpu: 42.126, load: [0.15, 1.333, 7.0], net_rx_total: u64::MAX, ..Metrics::default() };
        let value = serde_json::to_value(metrics).unwrap();
        assert_eq!(value["cpu"], 42.13);
        assert_eq!(value["load"], serde_json::json!([0.15, 1.33, 7.0]));
        assert_eq!(value["net_rx_total"], u64::MAX);
    }

    #[test]
    fn the_public_test_matches_the_hubs() {
        for (ip, public) in [
            ("203.0.113.7", true),
            ("10.0.0.1", false),
            ("100.64.0.1", false),
            ("198.18.0.1", false),
            ("2001:db8::1", true),
            ("fd00::1", false),
            ("fe80::1", false),
        ] {
            assert_eq!(is_public(ip.parse().unwrap()), public);
        }
    }
}
