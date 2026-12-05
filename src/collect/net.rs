//! FreeBSD interface byte counters and address selection.

use std::collections::{HashMap, HashSet};
use std::ffi::{CStr, CString};
use std::net::IpAddr;

use super::{is_public, Ifaces};

#[cfg(target_os = "freebsd")]
pub(super) use native::{addresses, Network};

#[derive(Debug, PartialEq, Eq)]
pub(super) struct Interface {
    pub(super) name: String,
    pub(super) rx: u64,
    pub(super) tx: u64,
    pub(super) index: u16,
    pub(super) counter_epoch: i64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LinkKind {
    Carrier,
    Loopback,
    Bridge,
    Stacked,
    Vlan,
    VirtualPort,
    Overlay,
    WireGuard,
}

const IFT_BRIDGE: u8 = 0xd1;
const IFT_L2VLAN: u8 = 0x87;
const IFT_IEEE8023ADLAG: u8 = 0xa1;
const IFT_INFINIBANDLAG: u8 = 0xc8;

fn kind_from_type(link_type: u8) -> Option<LinkKind> {
    // FreeBSD net/if_types.h.
    const IFT_LOOP: u8 = 0x18;
    const IFT_TUNNEL: u8 = 0x83;
    const IFT_L3IPVLAN: u8 = 0x88;
    const IFT_L3IPXVLAN: u8 = 0x89;
    const IFT_STF: u8 = 0xd7;
    const IFT_GIF: u8 = 0xf0;
    const IFT_ENC: u8 = 0xf4;
    const IFT_PFLOG: u8 = 0xf6;
    const IFT_PFSYNC: u8 = 0xf7;
    const IFT_WIREGUARD: u8 = 0xf8;

    match link_type {
        IFT_LOOP => Some(LinkKind::Loopback),
        IFT_BRIDGE => Some(LinkKind::Bridge),
        IFT_L2VLAN | IFT_L3IPVLAN | IFT_L3IPXVLAN => Some(LinkKind::Vlan),
        IFT_TUNNEL | IFT_STF | IFT_GIF => Some(LinkKind::Stacked),
        IFT_ENC | IFT_PFLOG | IFT_PFSYNC => Some(LinkKind::Overlay),
        IFT_WIREGUARD => Some(LinkKind::WireGuard),
        _ => None,
    }
}

fn kind_from_group(group: &[u8]) -> Option<LinkKind> {
    match group {
        b"bridge" => Some(LinkKind::Bridge),
        b"lagg" | b"gre" | b"gif" | b"stf" | b"me" | b"vxlan" | b"geneve" => Some(LinkKind::Stacked),
        b"vlan" => Some(LinkKind::Vlan),
        b"epair" | b"tap" | b"vmnet" => Some(LinkKind::VirtualPort),
        b"tun" | b"ovpn" | b"enc" | b"pflog" | b"pfsync" => Some(LinkKind::Overlay),
        b"wg" => Some(LinkKind::WireGuard),
        _ => None,
    }
}

fn overlay_name(name: &str) -> bool {
    [
        "docker",
        "br-",
        "virbr",
        "cni",
        "flannel",
        "podman",
        "fwbr",
        "fwpr",
        "fwln",
        "ifb",
        "gretap",
        "erspan",
        "kube",
        "cali",
        "nerdctl",
        "lxc",
        "cilium",
        "tun",
        "tailscale",
        "zt",
        "pflog",
        "pfsync",
        "enc",
        "fwe",
        "ovpn",
    ]
    .iter()
    .any(|prefix| name.starts_with(prefix))
}

fn kind_from_name(name: &str) -> LinkKind {
    // Keep the FreeBSD default name rules when the native metadata is ambiguous.
    if overlay_name(name) {
        return LinkKind::Overlay;
    }
    let prefixes: &[(&[&str], LinkKind)] = &[
        (&["lo"], LinkKind::Loopback),
        (&["wg"], LinkKind::WireGuard),
        (&["vlan"], LinkKind::Vlan),
        (&["epair", "vnet", "tap", "vmnet"], LinkKind::VirtualPort),
        (&["br", "vmbr"], LinkKind::Bridge),
        (&["lagg", "bond", "pppoe-", "gif", "stf", "gre", "vxlan", "geneve"], LinkKind::Stacked),
    ];
    for &(names, kind) in prefixes {
        if names.iter().any(|prefix| name.starts_with(prefix)) {
            return kind;
        }
    }
    if name
        .rsplit_once('.')
        .is_some_and(|(_, tag)| !tag.is_empty() && tag.bytes().all(|b| b.is_ascii_digit()))
    {
        return LinkKind::Vlan;
    }
    LinkKind::Carrier
}

fn classify(
    name: &str,
    link_type: u8,
    link_addr_type: u8,
    loopback: bool,
    group: impl FnOnce() -> Option<LinkKind>,
) -> LinkKind {
    if loopback {
        return LinkKind::Loopback;
    }
    // wireguard-go uses a tun device, which FreeBSD reports as IFT_PPP.
    const IFT_PPP: u8 = 0x17;
    let userspace_wg = (link_type == IFT_PPP || link_addr_type == IFT_PPP) && name.starts_with("wg");
    kind_from_type(link_type)
        .or_else(|| userspace_wg.then_some(LinkKind::WireGuard))
        .or_else(group)
        .or_else(|| kind_from_type(link_addr_type))
        .unwrap_or_else(|| match link_type {
            // FreeBSD marks the member with these types. The lagg master has its own group.
            IFT_IEEE8023ADLAG | IFT_INFINIBANDLAG => LinkKind::Carrier,
            _ => kind_from_name(name),
        })
}

struct Sample<'a> {
    name: &'a CStr,
    rx: u64,
    tx: u64,
    index: u16,
    counter_epoch: i64,
    kind: LinkKind,
    #[cfg(target_os = "freebsd")]
    link_type: u8,
}

impl Sample<'_> {
    fn into_interface(self) -> Interface {
        Interface {
            name: self.name.to_string_lossy().into_owned(),
            rx: self.rx,
            tx: self.tx,
            index: self.index,
            counter_epoch: self.counter_epoch,
        }
    }
}

#[derive(Default)]
struct VnetTopology {
    bridge_ports: HashSet<CString>,
    bridges_read: bool,
    vlan_independent: HashMap<CString, bool>,
}

impl VnetTopology {
    fn record_vlan(&mut self, vlan: &CStr, parent: &CStr, visible: &HashSet<&CStr>) {
        self.vlan_independent.insert(vlan.to_owned(), !parent.is_empty() && !visible.contains(parent));
    }

    // Missing topology leaves the earlier lone-port rule in effect.
    fn counts(&self, link: &Sample<'_>) -> Option<bool> {
        match link.kind {
            LinkKind::VirtualPort | LinkKind::Vlan if self.bridge_ports.contains(link.name) => Some(false),
            LinkKind::VirtualPort => self.bridges_read.then_some(true),
            LinkKind::Vlan => self.vlan_independent.get(link.name).copied(),
            kind => Some(kind == LinkKind::Carrier),
        }
    }
}

fn select_counted<'a>(
    links: impl IntoIterator<Item = Option<Sample<'a>>>,
    ifaces: &Ifaces,
    topology: Option<&VnetTopology>,
) -> Option<Vec<Interface>> {
    let mut counted = Vec::new();
    let mut carrier_visible = false;
    let mut ports = (0, None);
    let mut vlans = (0, None);
    for link in links {
        let link = link?;
        let carrier = link.kind == LinkKind::Carrier;
        let default_count = topology.map_or(Some(carrier), |vnet| vnet.counts(&link));
        let selected = ifaces.counts(&link.name.to_string_lossy(), default_count.unwrap_or(false));
        if topology.is_some() {
            carrier_visible |= carrier;
            let group = match link.kind {
                LinkKind::VirtualPort => Some(&mut ports),
                LinkKind::Vlan => Some(&mut vlans),
                _ => None,
            };
            if let Some((visible, candidate)) = group {
                *visible += 1;
                if !selected && default_count.is_none() {
                    *candidate = Some(link);
                    continue;
                }
            }
        }
        if selected {
            counted.push(link.into_interface());
        }
    }
    // With topology unavailable, a lone epair or VLAN can be the wire a VNET jail sees.
    // Use the visible set before applying user exclusions.
    let lone_uplink = match (carrier_visible, ports.0, vlans.0) {
        (false, 1, _) => ports.1,
        (false, 0, 1) => vlans.1,
        _ => None,
    };
    if let Some(link) = lone_uplink.filter(|link| ifaces.counts(&link.name.to_string_lossy(), true)) {
        counted.push(link.into_interface());
    }
    Some(counted)
}

fn reportable(name: &str, ip: IpAddr, link: LinkKind, up: bool, vnet: bool) -> bool {
    if !up || ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() {
        return false;
    }
    let excluded = match ip {
        IpAddr::V4(v4) => v4.is_link_local() || v4.is_broadcast(),
        IpAddr::V6(v6) => v6.is_unicast_link_local() || v6.segments()[..2] == [0x2606, 0x4700],
    };
    // Stacking and bridge membership apply to byte totals. A forwarding link
    // can still hold this machine's address.
    !excluded
        && match link {
            LinkKind::Carrier | LinkKind::Bridge | LinkKind::Stacked | LinkKind::Vlan => !overlay_name(name),
            LinkKind::VirtualPort => vnet && !overlay_name(name),
            LinkKind::WireGuard => ip.is_ipv6() && is_public(ip),
            LinkKind::Loopback | LinkKind::Overlay => false,
        }
}

// FreeBSD netinet6/in6_var.h. A transient address remains a fallback.
const IN6_IFF_TENTATIVE: i32 = 0x02;
const IN6_IFF_DUPLICATED: i32 = 0x04;
const IN6_IFF_DETACHED: i32 = 0x08;
const IN6_IFF_DEPRECATED: i32 = 0x10;
const IN6_IFF_TEMPORARY: i32 = 0x80;
const TRANSIENT_V6: i32 =
    IN6_IFF_TENTATIVE | IN6_IFF_DUPLICATED | IN6_IFF_DETACHED | IN6_IFF_DEPRECATED | IN6_IFF_TEMPORARY;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Stability {
    Stable,
    Unknown,
    Transient,
}

type RankedAddress = (IpAddr, (bool, Stability));

#[derive(Default)]
struct AddressSelection {
    v4: Option<RankedAddress>,
    v6: Option<RankedAddress>,
}

impl AddressSelection {
    fn consider(&mut self, ip: IpAddr, flags: Option<i32>) {
        let best = if ip.is_ipv6() { &mut self.v6 } else { &mut self.v4 };
        let stability = match flags {
            Some(flags) if flags & TRANSIENT_V6 != 0 => Stability::Transient,
            None if ip.is_ipv6() => Stability::Unknown,
            _ => Stability::Stable,
        };
        let rank = (!is_public(ip), stability);
        if best.is_none_or(|(_, previous)| rank < previous) {
            *best = Some((ip, rank));
        }
    }

    fn into_strings(self) -> (String, String) {
        let format =
            |selection: Option<(IpAddr, _)>| selection.map_or_else(String::new, |(ip, _)| ip.to_string());
        (format(self.v4), format(self.v6))
    }
}

#[cfg(target_os = "freebsd")]
mod native {
    use std::cell::OnceCell;
    use std::collections::{HashMap, HashSet};
    use std::ffi::{CStr, CString};
    use std::io;
    use std::iter;
    use std::mem::{offset_of, size_of, size_of_val};
    use std::net::{Ipv4Addr, Ipv6Addr};
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
    use std::ptr;
    use std::time::{Duration, Instant};

    use super::{
        classify, kind_from_group, reportable, select_counted, AddressSelection, Ifaces, Interface, IpAddr,
        LinkKind, Sample, VnetTopology, IFT_BRIDGE, IFT_L2VLAN,
    };

    const TOPOLOGY_REFRESH: Duration = Duration::from_secs(30);
    const LINK_STATE_DOWN: u8 = 1;
    const IFF_UP: u32 = libc::IFF_UP as u32;
    const IFF_LOOPBACK: u32 = libc::IFF_LOOPBACK as u32;

    #[derive(Default)]
    pub(in super::super) struct Network {
        groups: HashMap<u16, CachedGroup>,
        refresh_at: Option<Instant>,
        vnet: Option<bool>,
        vnet_cache: Option<CachedVnet>,
    }

    struct CachedGroup {
        name: CString,
        counter_epoch: i64,
        kind: Option<LinkKind>,
    }

    struct TopologyLink {
        name: CString,
        index: u16,
        counter_epoch: i64,
        kind: LinkKind,
        link_type: u8,
    }

    struct CachedVnet {
        links: Vec<TopologyLink>,
        topology: VnetTopology,
    }

    impl CachedVnet {
        fn matches(&self, links: &[Sample<'_>]) -> bool {
            self.links.len() == links.len()
                && self.links.iter().zip(links).all(|(old, new)| {
                    old.name.as_c_str() == new.name
                        && old.index == new.index
                        && old.counter_epoch == new.counter_epoch
                        && old.kind == new.kind
                        && old.link_type == new.link_type
                })
        }

        fn read(links: &[Sample<'_>], queries: &Queries) -> Self {
            let mut topology = VnetTopology { bridges_read: true, ..VnetTopology::default() };
            let visible: HashSet<_> = links.iter().map(|link| link.name).collect();
            for link in links {
                match (link.kind, link.link_type) {
                    (LinkKind::Bridge, IFT_BRIDGE) => {
                        if let Some(members) = queries.bridge_members(link.name) {
                            for member in members {
                                match CStr::from_bytes_until_nul(&member.name) {
                                    Ok(name) if !name.is_empty() => {
                                        topology.bridge_ports.insert(name.to_owned());
                                    }
                                    _ => topology.bridges_read = false,
                                }
                            }
                        } else {
                            topology.bridges_read = false;
                        }
                    }
                    (LinkKind::Bridge, _) => topology.bridges_read = false,
                    (LinkKind::Vlan, IFT_L2VLAN) => {
                        // SIOCGETVLAN is a driver-specific query. Only send it to if_vlan types.
                        if let Some(parent) = queries.vlan_parent(link.name) {
                            if let Ok(parent) = CStr::from_bytes_until_nul(&parent) {
                                topology.record_vlan(link.name, parent, &visible);
                            }
                        }
                    }
                    _ => {}
                }
            }
            let links = links
                .iter()
                .map(|link| TopologyLink {
                    name: link.name.to_owned(),
                    index: link.index,
                    counter_epoch: link.counter_epoch,
                    kind: link.kind,
                    link_type: link.link_type,
                })
                .collect();
            Self { links, topology }
        }
    }

    impl Network {
        pub(in super::super) fn counted(&mut self, ifaces: &Ifaces) -> Option<Vec<Interface>> {
            let snapshot = Snapshot::read()?;
            let now = Instant::now();
            if self.refresh_at.is_none_or(|refresh_at| now >= refresh_at) {
                self.groups.clear();
                self.vnet_cache = None;
                self.refresh_at = Some(now + TOPOLOGY_REFRESH);
            }
            let queries = Queries::default();
            let vnet = *self.vnet.get_or_insert_with(owns_vnet);
            let links = snapshot.records().filter_map(|record| match sockaddr_header(record) {
                Some((libc::AF_LINK, len)) => Some(self.sample(record, len, &queries)),
                _ => None,
            });
            if !vnet {
                return select_counted(links, ifaces, None);
            }
            let links = links.collect::<Option<Vec<_>>>()?;
            if self.vnet_cache.as_ref().is_some_and(|cache| !cache.matches(&links)) {
                self.vnet_cache = None;
            }
            let cache = self.vnet_cache.get_or_insert_with(|| CachedVnet::read(&links, &queries));
            select_counted(links.into_iter().map(Some), ifaces, Some(&cache.topology))
        }

        fn sample<'a>(
            &mut self,
            record: &'a libc::ifaddrs,
            len: usize,
            queries: &Queries,
        ) -> Option<Sample<'a>> {
            let link = Link::read(record, len)?;
            let (rx, tx, counter_epoch) = link.counters()?;
            let name = link.name.to_string_lossy();
            let kind = link.classify(&name, || {
                // A new index, rename or new counter epoch needs classification immediately.
                if let Some(group) = self.groups.get(&link.index).filter(|group| {
                    group.name.as_c_str() == link.name && group.counter_epoch == counter_epoch
                }) {
                    return group.kind;
                }
                let kind = queries.group_kind(link.name);
                self.groups
                    .insert(link.index, CachedGroup { name: link.name.to_owned(), counter_epoch, kind });
                kind
            });
            Some(Sample {
                name: link.name,
                rx,
                tx,
                index: link.index,
                counter_epoch,
                kind,
                link_type: link.link_type,
            })
        }
    }

    pub(in super::super) fn addresses() -> (String, String) {
        let Some(snapshot) = Snapshot::read() else {
            return (String::new(), String::new());
        };
        let vnet = owns_vnet();
        let queries = Queries::default();
        let mut best = AddressSelection::default();
        let mut current_link = None;
        let mut current_kind = None;

        // FreeBSD getifaddrs places a link before its addresses and gives
        // those records the same name pointer. The kernel scopes IP records
        // to the caller's jail even where AF_LINK exposes host counters.
        for record in snapshot.records() {
            let Some((family, len)) = sockaddr_header(record) else { continue };
            if family == libc::AF_LINK {
                current_link = Link::read(record, len);
                current_kind = None;
                continue;
            }
            let link = current_link.as_ref().filter(|link| std::ptr::eq(link.name.as_ptr(), record.ifa_name));
            let up = record.ifa_flags & (IFF_UP | IFF_LOOPBACK) == IFF_UP
                && link.is_none_or(|link| link.state != LINK_STATE_DOWN);
            if !up {
                continue;
            }
            let (ip, v6) = match family {
                libc::AF_INET if len >= size_of::<libc::sockaddr_in>() => {
                    // SAFETY: the address family and length identify a complete sockaddr_in.
                    let addr = unsafe { record.ifa_addr.cast::<libc::sockaddr_in>().read_unaligned() };
                    (IpAddr::V4(Ipv4Addr::from(addr.sin_addr.s_addr.to_ne_bytes())), None)
                }
                libc::AF_INET6 if len >= size_of::<libc::sockaddr_in6>() => {
                    // SAFETY: the address family and length identify a complete sockaddr_in6.
                    let addr = unsafe { record.ifa_addr.cast::<libc::sockaddr_in6>().read_unaligned() };
                    (IpAddr::V6(Ipv6Addr::from(addr.sin6_addr.s6_addr)), Some(addr))
                }
                _ => continue,
            };
            let Some(name) = interface_name(record) else { continue };
            let text = name.to_string_lossy();
            let kind = if let Some(link) = link {
                *current_kind.get_or_insert_with(|| link.classify(&text, || queries.group_kind(name)))
            } else {
                classify(&text, 0, 0, false, || queries.group_kind(name))
            };
            if reportable(&text, ip, kind, up, vnet) {
                let flags = v6.and_then(|addr| queries.ipv6_flags(name, addr));
                best.consider(ip, flags);
            }
        }
        best.into_strings()
    }

    struct Snapshot(*mut libc::ifaddrs);

    impl Snapshot {
        fn read() -> Option<Self> {
            let mut head = ptr::null_mut();
            // SAFETY: getifaddrs writes the list head on success and transfers ownership.
            (unsafe { libc::getifaddrs(&mut head) } == 0).then(|| Self(head))
        }

        fn records(&self) -> impl Iterator<Item = &libc::ifaddrs> {
            // SAFETY: libc owns the initialized list layout. The borrow keeps it allocated.
            iter::successors(unsafe { self.0.as_ref() }, |record| unsafe { record.ifa_next.as_ref() })
        }
    }

    impl Drop for Snapshot {
        fn drop(&mut self) {
            // SAFETY: this is the head returned by getifaddrs. FreeBSD accepts a null head.
            unsafe { libc::freeifaddrs(self.0) };
        }
    }

    fn interface_name(record: &libc::ifaddrs) -> Option<&CStr> {
        // SAFETY: getifaddrs supplies a NUL-terminated name held by the snapshot.
        (!record.ifa_name.is_null()).then(|| unsafe { CStr::from_ptr(record.ifa_name) })
    }

    fn sockaddr_header(record: &libc::ifaddrs) -> Option<(libc::c_int, usize)> {
        let addr = record.ifa_addr;
        if addr.is_null() {
            return None;
        }
        // SAFETY: the length and family are the first two bytes of a FreeBSD sockaddr.
        // Read fields individually because the concrete sockaddr has variable length.
        let len = usize::from(unsafe { (&raw const (*addr).sa_len).read() });
        (len >= 2).then(|| (unsafe { (&raw const (*addr).sa_family).read() }.into(), len))
    }

    struct Link<'a> {
        name: &'a CStr,
        index: u16,
        address_type: u8,
        link_type: u8,
        state: u8,
        loopback: bool,
        data: *const libc::if_data,
        data_len: usize,
    }

    impl<'a> Link<'a> {
        fn read(record: &'a libc::ifaddrs, len: usize) -> Option<Self> {
            if len < offset_of!(libc::sockaddr_dl, sdl_nlen) {
                return None;
            }
            let addr = record.ifa_addr.cast::<libc::sockaddr_dl>();
            // SAFETY: the AF_LINK sockaddr contains these fields within its stated length.
            let index = unsafe { (&raw const (*addr).sdl_index).read_unaligned() };
            let address_type = unsafe { (&raw const (*addr).sdl_type).read() };
            let data = record.ifa_data.cast::<libc::if_data>();
            // SAFETY: for AF_LINK, getifaddrs copies if_data starting with its length header.
            let data_len = if data.is_null() {
                0
            } else {
                usize::from(unsafe { (&raw const (*data).ifi_datalen).read_unaligned() })
            };
            let (link_type, state) = if data_len >= offset_of!(libc::if_data, ifi_mtu) {
                // SAFETY: both fields lie within the validated if_data header.
                unsafe { ((&raw const (*data).ifi_type).read(), (&raw const (*data).ifi_link_state).read()) }
            } else {
                (0, 0)
            };
            Some(Self {
                name: interface_name(record)?,
                index,
                address_type,
                link_type,
                state,
                loopback: record.ifa_flags & IFF_LOOPBACK != 0,
                data,
                data_len,
            })
        }

        fn classify(&self, name: &str, group: impl FnOnce() -> Option<LinkKind>) -> LinkKind {
            classify(name, self.link_type, self.address_type, self.loopback, group)
        }

        fn counters(&self) -> Option<(u64, u64, i64)> {
            let data = self.data;
            if self.data_len < offset_of!(libc::if_data, ifi_obytes) + size_of::<u64>() {
                return None;
            }
            // SAFETY: read only the counter fields inside the kernel's ifi_datalen.
            let rx = unsafe { (&raw const (*data).ifi_ibytes).read_unaligned() };
            let tx = unsafe { (&raw const (*data).ifi_obytes).read_unaligned() };
            let epoch = if self.data_len >= offset_of!(libc::if_data, __ifi_epoch) + size_of::<libc::time_t>()
            {
                // SAFETY: the time_t member of ifi_epoch is present in this record.
                unsafe { (&raw const (*data).__ifi_epoch.tt).read_unaligned() }
            } else {
                0
            };
            #[allow(clippy::unnecessary_cast)] // time_t can be narrower on 32-bit FreeBSD.
            Some((rx, tx, epoch as i64))
        }
    }

    fn owns_vnet() -> bool {
        let mut owns_vnet: libc::c_int = 0;
        let mut len = size_of_val(&owns_vnet);
        // SAFETY: security.jail.vnet is a read-only int for the calling process.
        let result = unsafe {
            libc::sysctlbyname(
                c"security.jail.vnet".as_ptr(),
                (&raw mut owns_vnet).cast(),
                &mut len,
                ptr::null_mut(),
                0,
            )
        };
        result == 0 && len == size_of_val(&owns_vnet) && owns_vnet != 0
    }

    type IfName = [u8; libc::IFNAMSIZ];

    fn request_name(name: &CStr) -> Option<IfName> {
        let mut field = IfName::default();
        let bytes = name.to_bytes_with_nul();
        field.get_mut(..bytes.len())?.copy_from_slice(bytes);
        Some(field)
    }

    fn c_request_name(name: &CStr) -> Option<[libc::c_char; libc::IFNAMSIZ]> {
        Some(request_name(name)?.map(|byte| libc::c_char::from_ne_bytes([byte])))
    }

    // Definitions from net/if.h, netinet6/in6_var.h and sys/ioccom.h.
    #[repr(C)]
    union GroupData {
        group: IfName,
        groups: *mut IfName,
    }

    #[repr(C)]
    struct GroupRequest {
        name: IfName,
        len: libc::c_uint,
        data: GroupData,
    }

    #[repr(C)]
    union In6Data {
        addr: libc::sockaddr_in6,
        flags: libc::c_int,
        stats: [u64; 34], // struct icmp6_ifstat is the largest union member.
    }

    #[repr(C)]
    struct In6Request {
        name: IfName,
        data: In6Data,
    }

    // FreeBSD 14 net/if_bridgevar.h: ifbreq is returned as an array of
    // 80-byte records. Only ifbr_ifsname is needed, including for span ports.
    #[derive(Clone, Copy)]
    #[repr(C, align(4))]
    struct BridgeMember {
        name: IfName,
        details: [u8; 64],
    }

    // ifbifconf: the union contains either a byte or ifbreq pointer.
    #[repr(C)]
    struct BridgeList {
        len: u32,
        members: *mut BridgeMember,
    }

    // FreeBSD 14 net/if_vlan_var.h: returned through ifreq.ifr_data.
    #[repr(C)]
    #[derive(Default)]
    struct VlanConfig {
        parent: IfName,
        tag: u16,
        protocol: u16,
    }

    const fn iowr<T>(number: u8) -> libc::c_ulong {
        0xc000_0000
            | ((size_of::<T>() as libc::c_ulong) << 16)
            | ((b'i' as libc::c_ulong) << 8)
            | number as libc::c_ulong
    }

    const SIOCGIFGROUP: libc::c_ulong = iowr::<GroupRequest>(136);
    const SIOCGIFAFLAG_IN6: libc::c_ulong = iowr::<In6Request>(73);
    // sys/sockio.h and net/if_bridgevar.h. SIOCGETVLAN aliases SIOCGIFGENERIC.
    const SIOCGDRVSPEC: libc::c_ulong = iowr::<libc::ifdrv>(123);
    const BRDGGIFS: libc::c_ulong = 6;
    const SIOCGETVLAN: libc::c_ulong = iowr::<libc::ifreq>(58);

    const _: () = {
        assert!(offset_of!(libc::if_data, ifi_ibytes) == 64);
        assert!(offset_of!(libc::if_data, ifi_obytes) == 72);
        assert!(offset_of!(libc::if_data, __ifi_epoch) == 128);
        assert!(offset_of!(In6Request, data) == 16 && size_of::<In6Request>() == 288);
        assert!(offset_of!(BridgeMember, details) == 16 && size_of::<BridgeMember>() == 80);
        assert!(offset_of!(VlanConfig, tag) == 16 && size_of::<VlanConfig>() == 20);
        #[cfg(target_pointer_width = "64")]
        {
            assert!(offset_of!(GroupRequest, data) == 24 && size_of::<GroupRequest>() == 40);
            assert!(offset_of!(BridgeList, members) == 8 && size_of::<BridgeList>() == 16);
            assert!(size_of::<libc::ifdrv>() == 40 && size_of::<libc::ifreq>() == 32);
        }
    };

    impl GroupRequest {
        fn read(&mut self, fd: RawFd, entries: &mut [IfName]) -> io::Result<()> {
            self.len = size_of_val(entries) as libc::c_uint;
            self.data.groups = entries.as_mut_ptr();
            // SAFETY: the ioctl reads/writes the native ifgroupreq. With length zero
            // it only sizes the response. Otherwise it writes at most len bytes to entries.
            if unsafe { libc::ioctl(fd, SIOCGIFGROUP, self as *mut Self) } == 0 {
                Ok(())
            } else {
                Err(io::Error::last_os_error())
            }
        }
    }

    #[derive(Default)]
    struct Queries {
        ipv4: OnceCell<Option<OwnedFd>>,
        ipv6: OnceCell<Option<OwnedFd>>,
    }

    impl Queries {
        fn ipv6(&self) -> Option<&OwnedFd> {
            self.ipv6.get_or_init(|| control_socket(libc::AF_INET6)).as_ref()
        }

        fn control_fd(&self) -> Option<RawFd> {
            self.ipv4
                .get_or_init(|| control_socket(libc::AF_INET))
                .as_ref()
                .or_else(|| self.ipv6())
                .map(AsRawFd::as_raw_fd)
        }

        fn group_kind(&self, name: &CStr) -> Option<LinkKind> {
            let fd = self.control_fd()?;
            let mut req = GroupRequest {
                name: request_name(name)?,
                len: 0,
                data: GroupData { group: IfName::default() },
            };
            let first_kind = |entries: &[IfName]| {
                entries.iter().find_map(|entry| kind_from_group(entry.split(|&b| b == 0).next()?))
            };
            let mut entries = [IfName::default(); 8];
            match req.read(fd, &mut entries) {
                Ok(()) => first_kind(&entries),
                Err(error) if error.raw_os_error() == Some(libc::EINVAL) => {
                    // Too many groups for the stack buffer. Size once and retry once.
                    req.read(fd, &mut []).ok()?;
                    let len = req.len as usize;
                    let count = len / size_of::<IfName>();
                    if !len.is_multiple_of(size_of::<IfName>()) || !(1..=4096).contains(&count) {
                        return None;
                    }
                    let mut entries = vec![IfName::default(); count];
                    req.read(fd, &mut entries).ok()?;
                    first_kind(&entries)
                }
                Err(_) => None, // The jail may deny topology reads. Keep the type and name rules.
            }
        }

        fn bridge_members(&self, name: &CStr) -> Option<Vec<BridgeMember>> {
            let fd = self.control_fd()?;
            let name = c_request_name(name)?;
            let bytes = read_bridge_list(fd, name, &mut [])?;
            let stride = size_of::<BridgeMember>();
            let count = bytes / stride;
            if !bytes.is_multiple_of(stride) || count > usize::from(u16::MAX) {
                return None;
            }
            // A full buffer may be truncated if the list grew after sizing.
            let mut members = vec![BridgeMember { name: IfName::default(), details: [0; 64] }; count + 1];
            let bytes = read_bridge_list(fd, name, &mut members)?;
            if !bytes.is_multiple_of(stride) || bytes / stride >= members.len() {
                return None;
            }
            members.truncate(bytes / stride);
            Some(members)
        }

        fn vlan_parent(&self, name: &CStr) -> Option<IfName> {
            let fd = self.control_fd()?;
            let mut vlan = VlanConfig::default();
            // SAFETY: ifreq's fields are C integers, pointers and unions of those fields.
            let mut request: libc::ifreq = unsafe { std::mem::zeroed() };
            request.ifr_name = c_request_name(name)?;
            request.ifr_ifru.ifru_data = (&raw mut vlan).cast();
            // SAFETY: if_vlan copies one native vlanreq into this live output buffer.
            if unsafe { libc::ioctl(fd, SIOCGETVLAN, &raw mut request) } != 0 {
                return None;
            }
            Some(vlan.parent)
        }

        fn ipv6_flags(&self, name: &CStr, addr: libc::sockaddr_in6) -> Option<libc::c_int> {
            let fd = self.ipv6()?.as_raw_fd();
            let mut req = In6Request { name: request_name(name)?, data: In6Data { stats: [0; 34] } };
            req.data.addr = addr;
            // SAFETY: the request contains the full native in6_ifreq.
            if unsafe { libc::ioctl(fd, SIOCGIFAFLAG_IN6, &raw mut req) } != 0 {
                return None;
            }
            // SAFETY: the successful ioctl writes ifru_flags6 at the start of the union.
            Some(unsafe { req.data.flags })
        }
    }

    fn read_bridge_list(
        fd: RawFd,
        name: [libc::c_char; libc::IFNAMSIZ],
        members: &mut [BridgeMember],
    ) -> Option<usize> {
        let mut list =
            BridgeList { len: u32::try_from(size_of_val(members)).ok()?, members: members.as_mut_ptr() };
        let mut request = libc::ifdrv {
            ifd_name: name,
            ifd_cmd: BRDGGIFS,
            ifd_len: size_of::<BridgeList>(),
            ifd_data: (&raw mut list).cast(),
        };
        // SAFETY: BRDGGIFS updates the native ifbifconf and copies out at most
        // its input length. A zero length asks only for the required bytes.
        if unsafe { libc::ioctl(fd, SIOCGDRVSPEC, &raw mut request) } != 0 {
            return None;
        }
        Some(list.len as usize)
    }

    fn control_socket(family: libc::c_int) -> Option<OwnedFd> {
        // SAFETY: an unbound datagram socket is used solely for the read-only interface ioctls.
        let fd = unsafe { libc::socket(family, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
        // SAFETY: a successful socket call returns a fresh descriptor.
        (fd >= 0).then(|| unsafe { OwnedFd::from_raw_fd(fd) })
    }

    #[cfg(test)]
    #[test]
    fn af_link_reads_byte_totals_and_index_when_epoch_is_missing() {
        let mut addr = libc::sockaddr_dl {
            sdl_len: size_of::<libc::sockaddr_dl>() as u8,
            sdl_family: libc::AF_LINK as u8,
            sdl_index: 7,
            sdl_type: 0xd1, // bridge, so the fixture needs no group ioctl
            sdl_nlen: 0,
            sdl_alen: 0,
            sdl_slen: 0,
            sdl_data: [0; 46],
        };
        // SAFETY: if_data consists of integer fields and unions with integer members.
        let mut data: libc::if_data = unsafe { std::mem::zeroed() };
        data.ifi_type = addr.sdl_type;
        data.ifi_ibytes = 1 << 40;
        data.ifi_obytes = 1 << 41;
        data.__ifi_epoch.tt = 93;
        let mut name = *b"lan\0";
        let mut record = libc::ifaddrs {
            ifa_next: ptr::null_mut(),
            ifa_name: name.as_mut_ptr().cast(),
            ifa_flags: IFF_UP,
            ifa_addr: (&raw mut addr).cast(),
            ifa_netmask: ptr::null_mut(),
            ifa_dstaddr: ptr::null_mut(),
            ifa_data: ptr::null_mut(),
        };
        let ifaces = Ifaces::parse("lan").unwrap();
        for (len, counter_epoch) in [(size_of::<libc::if_data>(), 93), (80, 0)] {
            data.ifi_datalen = len as u16;
            record.ifa_data = (&raw mut data).cast();
            let mut network = Network::default();
            let sample = network.sample(&record, size_of::<libc::sockaddr_dl>(), &Queries::default());
            assert_eq!(
                select_counted([sample], &ifaces, None),
                Some(vec![Interface {
                    name: "lan".into(),
                    rx: 1 << 40,
                    tx: 1 << 41,
                    index: 7,
                    counter_epoch
                }]),
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample<'a>(name: &'a CStr, link_type: u8, group: Option<&str>) -> Option<Sample<'a>> {
        let kind = classify(&name.to_string_lossy(), link_type, 0x06, false, || {
            group.and_then(|g| kind_from_group(g.as_bytes()))
        });
        Some(Sample {
            name,
            rx: 101,
            tx: 202,
            index: 7,
            counter_epoch: 19,
            kind,
            #[cfg(target_os = "freebsd")]
            link_type,
        })
    }

    fn names(rows: Vec<Option<Sample<'_>>>, spec: &str, vnet: bool) -> Vec<String> {
        let topology = VnetTopology::default();
        names_with_topology(rows, spec, vnet.then_some(&topology))
    }

    fn names_with_topology(
        rows: Vec<Option<Sample<'_>>>,
        spec: &str,
        topology: Option<&VnetTopology>,
    ) -> Vec<String> {
        select_counted(rows, &Ifaces::parse(spec).unwrap(), topology)
            .unwrap()
            .into_iter()
            .map(|sample| sample.name)
            .collect()
    }

    #[test]
    fn renamed_links_count_on_the_carrier_including_lagg_members() {
        let rows = || {
            vec![
                sample(c"igc0", 0xa1, None),        // lagg member reports IFT_IEEE8023ADLAG
                sample(c"wan", 0x06, Some("lagg")), // lagg master reports IFT_ETHER
                sample(c"lan", 0xd1, None),         // bridge
                sample(c"guestlan", 0x87, None),    // VLAN
                sample(c"transit", 0xf0, None),     // gif tunnel
                sample(c"mesh", 0x17, Some("tun")), // tun also reports IFT_PPP
                sample(c"guest", 0x06, Some("epair")),
                sample(c"switch", 0x06, Some("vxlan")),
                sample(c"ppp0", 0x17, None),
            ]
        };
        assert_eq!(names(rows(), "", false), ["igc0", "ppp0"]);
        assert_eq!(names(rows(), "wan,guest,-wan", false), ["guest"]);
    }

    #[test]
    fn restricted_topology_keeps_name_defaults_and_the_lone_vnet_port() {
        let rows = || vec![sample(c"lo0", 0, None), sample(c"epair0b", 0, None), sample(c"lagg0", 0, None)];
        assert!(names(rows(), "", false).is_empty());
        assert_eq!(names(rows(), "", true), ["epair0b"]);
        assert!(names(rows(), "-epair0b", true).is_empty());
        assert_eq!(names(rows(), "lagg0", true), ["lagg0"]);

        let mut jail = rows();
        jail.push(sample(c"guest", 0x06, Some("epair")));
        assert!(names(jail, "", true).is_empty());

        let mut jail = rows();
        jail.push(sample(c"igc0", 0x06, None));
        assert_eq!(names(jail, "", true), ["igc0"]);
        assert_eq!(names(vec![sample(c"uplink", 0x06, Some("epair"))], "", true), ["uplink"]);
        assert_eq!(names(vec![sample(c"tagged", 0x87, None)], "", true), ["tagged"]);
        assert_eq!(
            names(vec![sample(c"uplink", 0x06, Some("epair")), sample(c"tagged", 0x87, None)], "", true),
            ["uplink"],
        );
    }

    #[test]
    fn vnet_counts_independent_ports_and_keeps_physical_bridge_members() {
        let rows = || {
            vec![
                sample(c"lagg-port", 0xa1, None),
                sample(c"agg", 0x06, Some("lagg")),
                sample(c"local", 0xd1, None),
                sample(c"guest", 0x06, Some("epair")),
                sample(c"uplink", 0x06, Some("epair")),
                sample(c"second", 0x06, Some("tap")),
            ]
        };
        let mut topology = VnetTopology {
            bridge_ports: [c"lagg-port".to_owned(), c"guest".to_owned()].into(),
            bridges_read: true,
            ..VnetTopology::default()
        };
        assert_eq!(names_with_topology(rows(), "", Some(&topology)), ["lagg-port", "uplink", "second"]);
        assert_eq!(names_with_topology(rows(), "guest,second,-second", Some(&topology)), ["guest"]);

        // A known bridge port remains excluded when another bridge refuses its query.
        topology.bridges_read = false;
        assert!(
            names_with_topology(vec![sample(c"guest", 0x06, Some("epair"))], "", Some(&topology)).is_empty()
        );
    }

    #[test]
    fn vnet_vlan_counts_follow_visible_parents_and_keep_unconfigured_vlans_out() {
        let rows = || {
            vec![
                sample(c"wire", 0x06, None),
                sample(c"local-tag", 0x87, None),
                sample(c"remote-tag", 0x87, None),
                sample(c"empty-tag", 0x87, None),
                sample(c"inner-tag", 0x87, None),
            ]
        };
        let visible = [c"wire", c"local-tag", c"remote-tag", c"empty-tag", c"inner-tag"].into();
        let mut topology = VnetTopology::default();
        topology.record_vlan(c"local-tag", c"wire", &visible);
        topology.record_vlan(c"remote-tag", c"host-carrier", &visible);
        topology.record_vlan(c"empty-tag", c"", &visible);
        topology.record_vlan(c"inner-tag", c"remote-tag", &visible);
        assert_eq!(names_with_topology(rows(), "", Some(&topology)), ["wire", "remote-tag"]);
        assert_eq!(names_with_topology(rows(), "-wire", Some(&topology)), ["remote-tag"]);
        assert_eq!(names_with_topology(rows(), "local-tag", Some(&topology)), ["local-tag"]);
    }

    #[test]
    fn selected_counters_keep_interface_identity_and_empty_snapshots_are_valid() {
        let ifaces = Ifaces::default();
        assert_eq!(select_counted([], &ifaces, None), Some(vec![]));
        assert_eq!(select_counted([sample(c"igc0", 0x06, None), None], &ifaces, None), None);
        assert_eq!(
            select_counted([sample(c"igc0", 0x06, None)], &ifaces, None),
            Some(vec![Interface { name: "igc0".into(), rx: 101, tx: 202, index: 7, counter_epoch: 19 }]),
        );
    }

    #[test]
    fn identity_uses_stacked_addresses_and_ignores_down_local_and_guest_addresses() {
        let mut best = AddressSelection::default();
        for (name, ip, kind, up) in [
            ("em0", "169.254.2.3", LinkKind::Carrier, true),
            ("em0", "fe80::3", LinkKind::Carrier, true),
            ("em1", "203.0.113.9", LinkKind::Carrier, false),
            ("lan", "fe80::5", LinkKind::Stacked, true),
            ("lan", "127.0.0.2", LinkKind::Stacked, true),
            ("lan", "::1", LinkKind::Stacked, true),
            ("docker0", "203.0.113.10", LinkKind::Stacked, true),
            ("lan", "10.0.0.2", LinkKind::Stacked, true),
            ("broker", "2001:db8::1", LinkKind::Stacked, true),
        ] {
            let ip = ip.parse().unwrap();
            if reportable(name, ip, kind, up, false) {
                best.consider(ip, Some(0));
            }
        }
        assert_eq!(best.into_strings(), ("10.0.0.2".into(), "2001:db8::1".into()));
        let ip = "10.2.0.2".parse().unwrap();
        assert!(!reportable("guest", ip, LinkKind::VirtualPort, true, false));
        assert!(reportable("guest", ip, LinkKind::VirtualPort, true, true));
    }

    #[test]
    fn an_address_on_a_forwarding_device_does_not_need_its_counters_selected() {
        let mut best = AddressSelection::default();
        let ip = "2001:db8::1".parse().unwrap();
        let vxlan = classify("underlay-router", 0x06, 0x06, false, || kind_from_group(b"vxlan"));
        let named_tun = classify("tun9", 0x83, 0x83, false, || None);
        if reportable("tun9", "2001:db8::2".parse().unwrap(), named_tun, true, false) {
            best.consider("2001:db8::2".parse().unwrap(), Some(0));
        }
        if reportable("underlay-router", ip, vxlan, true, false) {
            best.consider(ip, Some(0));
        }
        assert_eq!(best.into_strings(), (String::new(), "2001:db8::1".into()));
        assert!(names(vec![sample(c"underlay-router", 0x06, Some("vxlan"))], "", false).is_empty());
    }

    #[test]
    fn only_public_ipv6_on_wireguard_is_reportable_and_warp_is_excluded_everywhere() {
        let kind = classify("tunnel-office", 0xf8, 0xf8, false, || None);
        for (address, expected) in [("10.9.0.2", false), ("fd00::2", false), ("2001:db8::2", true)] {
            assert_eq!(reportable("tunnel-office", address.parse().unwrap(), kind, true, false), expected);
        }
        for kind in [LinkKind::Carrier, LinkKind::Stacked, kind] {
            assert!(!reportable("uplink", "2606:4700:110:8a36::1".parse().unwrap(), kind, true, false));
        }
        let userspace = classify("wg0", 0x17, 0x17, false, || kind_from_group(b"tun"));
        assert!(reportable("wg0", "2001:db8::5".parse().unwrap(), userspace, true, false));
    }

    #[test]
    fn public_addresses_outrank_private_and_stable_ipv6_wins_public_ties() {
        let mut fallback = AddressSelection::default();
        fallback.consider("fd00::2".parse().unwrap(), Some(0));
        fallback.consider("2001:db8::4".parse().unwrap(), Some(IN6_IFF_TEMPORARY));
        assert_eq!(fallback.into_strings(), ("".into(), "2001:db8::4".into()));

        let mut best = AddressSelection::default();
        best.consider("10.0.0.2".parse().unwrap(), None);
        best.consider("fd00::2".parse().unwrap(), Some(0));
        best.consider("203.0.113.9".parse().unwrap(), None);
        best.consider("2001:db8::4".parse().unwrap(), Some(IN6_IFF_TEMPORARY));
        best.consider("2001:db8::3".parse().unwrap(), Some(IN6_IFF_DEPRECATED));
        best.consider("2001:db8::6".parse().unwrap(), None);
        best.consider("2001:db8::1".parse().unwrap(), Some(0));
        best.consider("2001:db8::2".parse().unwrap(), Some(0));
        assert_eq!(best.into_strings(), ("203.0.113.9".into(), "2001:db8::1".into()));
    }
}
