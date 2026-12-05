//! Reads FreeBSD kernel counters and host identity using their native ABI.

use std::ffi::CStr;
use std::io;
use std::ptr::null_mut;
use std::sync::OnceLock;

const CTL_MAXNAME: usize = 24;

struct Mib {
    oid: [libc::c_int; CTL_MAXNAME],
    len: usize,
}

impl Mib {
    fn named(name: &CStr) -> Option<Self> {
        let mut mib = Self { oid: [0; CTL_MAXNAME], len: CTL_MAXNAME };
        // SAFETY: The kernel receives a C name and a writable array of len integers.
        let result = unsafe { libc::sysctlnametomib(name.as_ptr(), mib.oid.as_mut_ptr(), &mut mib.len) };
        (result == 0 && (1..=CTL_MAXNAME).contains(&mib.len)).then_some(mib)
    }

    fn read(&self, buffer: &mut [u8]) -> io::Result<usize> {
        let mut len = buffer.len();
        // SAFETY: Both arrays are live for the call. A null newp makes it read-only.
        let result = unsafe {
            libc::sysctl(
                self.oid.as_ptr(),
                self.len as libc::u_int,
                buffer.as_mut_ptr().cast(),
                &mut len,
                null_mut(),
                0,
            )
        };
        if result != 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(len)
        }
    }

    fn size(&self) -> Option<usize> {
        let mut len = 0;
        // SAFETY: Null buffers request only the size of this existing MIB.
        let result = unsafe {
            libc::sysctl(self.oid.as_ptr(), self.len as libc::u_int, null_mut(), &mut len, null_mut(), 0)
        };
        (result == 0).then_some(len)
    }

    fn fixed<const N: usize>(&self) -> Option<[u8; N]> {
        let mut buffer = [0; N];
        (self.read(&mut buffer).ok()? == N).then_some(buffer)
    }

    fn scalar(&self) -> Option<u32> {
        Some(u32::from_ne_bytes(self.fixed()?))
    }

    fn table<'a>(&self, buffer: &'a mut Vec<u8>) -> Option<&'a [u8]> {
        const INITIAL_BYTES: usize = 4096;
        if buffer.is_empty() {
            buffer.resize(INITIAL_BYTES, 0);
        }
        // On a jail, a size query for pcblist can estimate the host table,
        // much larger than the visible records. Try the retained buffer first.
        let len = match self.read(buffer) {
            Ok(len) => len,
            Err(e) if e.raw_os_error() == Some(libc::ENOMEM) => {
                let required = self.size()?.max(buffer.len().checked_add(INITIAL_BYTES)?);
                buffer.try_reserve(required - buffer.len()).ok()?;
                buffer.resize(required, 0);
                self.read(buffer).ok()?
            }
            Err(_) => return None,
        };
        buffer.get(..len)
    }
}

struct Sources {
    cpu: Option<Mib>,
    vm: [Option<Mib>; 4],
    swap: Option<Mib>,
    tcp: Option<Mib>,
    udp: Option<Mib>,
    procs: Option<Mib>,
    pagesize: u64,
}

fn sources() -> &'static Sources {
    static SOURCES: OnceLock<Sources> = OnceLock::new();
    SOURCES.get_or_init(|| Sources {
        cpu: Mib::named(c"kern.cp_time"),
        vm: [
            c"vm.stats.vm.v_page_count",
            c"vm.stats.vm.v_free_count",
            c"vm.stats.vm.v_inactive_count",
            c"vm.stats.vm.v_laundry_count",
        ]
        .map(Mib::named),
        swap: Mib::named(c"vm.swap_info").filter(|mib| mib.len < CTL_MAXNAME),
        tcp: Mib::named(c"net.inet.tcp.pcblist"),
        udp: Mib::named(c"net.inet.udp.pcblist"),
        procs: Mib::named(c"kern.proc.proc"),
        // SAFETY: getpagesize has no arguments and returns the native page size.
        pagesize: unsafe { libc::getpagesize() } as u64,
    })
}

pub(super) fn cpu_times() -> Option<(u64, u64)> {
    const STATES: usize = 5;
    const WIDTH: usize = size_of::<libc::c_long>();
    let bytes = sources().cpu.as_ref()?.fixed::<{ STATES * WIDTH }>()?;
    let mut values = bytes.chunks_exact(WIDTH).filter_map(|chunk| {
        let raw = libc::c_long::from_ne_bytes(chunk.try_into().ok()?);
        u64::try_from(raw).ok()
    });
    let busy = values.by_ref().take(4).reduce(u64::saturating_add)?;
    let idle = values.next()?;
    Some((busy.saturating_add(idle), idle))
}

pub(super) fn load() -> [f32; 3] {
    let mut loads = [0.0; 3];
    // SAFETY: The array holds the three doubles requested from libc.
    if unsafe { libc::getloadavg(loads.as_mut_ptr(), 3) } == 3 {
        loads.map(|v| v as f32)
    } else {
        [0.0; 3]
    }
}

pub(super) fn uptime() -> u64 {
    // SAFETY: A zeroed timespec is valid, and clock_gettime initializes it on success.
    let mut ts: libc::timespec = unsafe { std::mem::zeroed() };
    let result = unsafe { libc::clock_gettime(libc::CLOCK_UPTIME, &mut ts) };
    if result == 0 {
        ts.tv_sec.max(0) as u64
    } else {
        0
    }
}

pub(super) fn boot_id() -> String {
    // Keep the timestamp used by prior FreeBSD releases as the prefix. Reading
    // it once keeps a wall-clock step from changing it mid-session.
    const WIDTH: usize = size_of::<libc::time_t>();
    let bytes = Mib::named(c"kern.boottime")
        .and_then(|mib| mib.fixed::<{ size_of::<libc::timeval>() }>())
        .and_then(|raw| raw[..WIDTH].try_into().ok());
    if let Some(seconds) = bytes.map(libc::time_t::from_ne_bytes).filter(|t| *t > 0) {
        return seconds.to_string();
    }
    Mib::named(c"kern.boot_id")
        .and_then(|mib| mib.fixed::<16>())
        .map_or_else(|| String::from("0"), |id| format!("{:032x}", u128::from_be_bytes(id)))
}

pub(super) fn memory() -> Option<(u64, u64)> {
    let s = sources();
    let read = |i: usize| s.vm[i].as_ref()?.scalar().map(u64::from);
    let total = read(0)?;
    let reclaimable = read(1)?.saturating_add(read(2)?).saturating_add(read(3).unwrap_or(0));
    Some((total.saturating_mul(s.pagesize), total.saturating_sub(reclaimable).saturating_mul(s.pagesize)))
}

/// The FreeBSD 14/15 native xswdev from vm/vm_param.h. Its counters are pages.
#[repr(C)]
struct SwapDevice {
    version: libc::c_uint,
    dev: libc::dev_t,
    flags: libc::c_int,
    pages: libc::c_int,
    used: libc::c_int,
}

pub(super) fn swap() -> Option<(u64, u64)> {
    let s = sources();
    let mib = s.swap.as_ref()?;
    let mut device_mib = Mib { oid: mib.oid, len: mib.len + 1 };
    let mut pages = 0u64;
    let mut used = 0u64;
    for index in 0..libc::c_int::MAX {
        device_mib.oid[mib.len] = index;
        let mut row = [0; size_of::<SwapDevice>()];
        match device_mib.read(&mut row) {
            Ok(len) if len == row.len() => {
                let field = |offset| Some(i32::from_ne_bytes(row.get(offset..offset + 4)?.try_into().ok()?));
                if field(0)? != 2 {
                    return None;
                }
                pages = pages.saturating_add(field(std::mem::offset_of!(SwapDevice, pages))?.max(0) as u64);
                used = used.saturating_add(field(std::mem::offset_of!(SwapDevice, used))?.max(0) as u64);
            }
            Err(e) if e.raw_os_error() == Some(libc::ENOENT) => break,
            _ => return None,
        }
    }
    Some((pages.saturating_mul(s.pagesize), used.saturating_mul(s.pagesize)))
}

#[derive(Default)]
pub(super) struct Counts {
    tcp: Vec<u8>,
    udp: Vec<u8>,
    procs: Vec<u8>,
}

impl Counts {
    pub(super) fn read(&mut self) -> [Option<u32>; 3] {
        let s = sources();
        [
            s.tcp.as_ref().and_then(|mib| pcb_count(mib.table(&mut self.tcp)?)),
            s.udp.as_ref().and_then(|mib| pcb_count(mib.table(&mut self.udp)?)),
            s.procs.as_ref().and_then(|mib| process_count(mib.table(&mut self.procs)?)),
        ]
    }
}

/// Both pcblist MIBs wrap the records visible to the calling credential in
/// two xinpgen records. xig_count may represent the entire network stack.
fn pcb_count(mut table: &[u8]) -> Option<u32> {
    const WIDTH: usize = size_of::<u64>(); // ksize_t on FreeBSD
    let length = |row: &[u8]| {
        usize::try_from(u64::from_ne_bytes(row.get(..WIDTH)?.try_into().ok()?)).ok().filter(|n| *n >= WIDTH)
    };
    let header = length(table)?;
    table = table.get(header..)?;
    let mut count = 0u32;
    while let Some(size) = length(table) {
        if size == header {
            return (table.len() == header).then_some(count);
        }
        table = table.get(size..)?;
        count = count.saturating_add(1);
    }
    None
}

/// `kern.proc.proc` returns one fixed-size kinfo_proc per visible process.
fn process_count(table: &[u8]) -> Option<u32> {
    if table.is_empty() {
        return Some(0);
    }
    let width = usize::try_from(i32::from_ne_bytes(table.get(..4)?.try_into().ok()?)).ok()?;
    if width < size_of::<i32>() || !table.len().is_multiple_of(width) {
        return None;
    }
    u32::try_from(table.len() / width).ok()
}

fn string(name: &CStr) -> Option<String> {
    let mut len = 0;
    // SAFETY: The name is terminated. A null output pointer requests the size only.
    if unsafe { libc::sysctlbyname(name.as_ptr(), null_mut(), &mut len, null_mut(), 0) } != 0 || len == 0 {
        return None;
    }
    let mut buffer = vec![0; len];
    // SAFETY: The buffer is writable for len bytes and no value is written to the MIB.
    if unsafe { libc::sysctlbyname(name.as_ptr(), buffer.as_mut_ptr().cast(), &mut len, null_mut(), 0) } != 0
    {
        return None;
    }
    let data = buffer.get(..len)?;
    let text = CStr::from_bytes_until_nul(data).ok()?.to_string_lossy();
    (!text.is_empty()).then(|| text.into_owned())
}

pub(super) fn facts() -> super::Facts {
    let kernel = string(c"kern.osrelease").unwrap_or_else(|| String::from("unknown"));
    let jailed = Mib::named(c"security.jail.jailed").and_then(|m| m.scalar()) == Some(1);
    let virt = if jailed {
        String::from("jail")
    } else {
        string(c"kern.vm_guest").unwrap_or_else(|| String::from("none"))
    };
    let (ipv4, ipv6) = super::net::addresses();
    super::Facts {
        hostname: string(c"kern.hostname").unwrap_or_else(|| String::from("unknown")),
        os: format!("FreeBSD {kernel}"),
        kernel,
        arch: std::env::consts::ARCH.into(),
        virt,
        cpu_name: string(c"hw.model").unwrap_or_else(|| String::from("unknown")),
        cpu_cores: Mib::named(c"hw.ncpu").and_then(|m| m.scalar()).unwrap_or(1).max(1),
        agent_version: env!("CARGO_PKG_VERSION").into(),
        ipv4,
        ipv6,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn records(lengths: &[u64]) -> Vec<u8> {
        let mut bytes = Vec::new();
        for &length in lengths {
            bytes.extend(length.to_ne_bytes());
            bytes.resize(bytes.len() + length as usize - 8, 0);
        }
        bytes
    }

    #[test]
    fn pcb_snapshot_counts_only_visible_records_and_requires_the_footer() {
        assert_eq!(pcb_count(&records(&[64, 64])), Some(0));
        assert_eq!(pcb_count(&records(&[64, 192, 256, 64])), Some(2));
        assert_eq!(pcb_count(&records(&[64, 192, 256])), None);
    }

    #[test]
    fn native_counter_sources_supply_coherent_data() {
        let (total, used) = memory().expect("memory counters are available");
        assert!(total > 0 && used <= total);
        assert!(cpu_times().is_some());
        assert!(Counts::default().read()[2].is_some_and(|count| count > 0));
        if let Some((total, used)) = swap() {
            assert!(used <= total);
            assert_eq!(total % sources().pagesize, 0);
        }
    }
}
