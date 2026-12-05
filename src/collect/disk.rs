//! Samples visible local filesystems independently of the WebSocket runtime.

use std::collections::HashSet;
use std::ffi::CStr;
use std::io;
use std::time::Duration;

use tokio::sync::oneshot;

type Usage = (u64, u64);
type Sample = (Scanner, Option<Usage>);

#[derive(Default)]
pub(super) struct Disk {
    scanner: Scanner,
    pending: Option<oneshot::Receiver<Sample>>,
    last: Usage,
}

impl Disk {
    pub(super) async fn initial(&mut self) -> Usage {
        self.start();
        self.wait(Duration::from_millis(250)).await;
        self.last
    }

    pub(super) async fn sample(&mut self) -> Usage {
        if self.start() {
            // Normally the fresh local metadata is ready in the same tick.
            // A stalled mount spends this budget once while its worker is busy.
            self.wait(Duration::from_millis(20)).await;
        }
        self.last
    }

    async fn wait(&mut self, budget: Duration) {
        if let Some(pending) = &mut self.pending {
            if let Ok(sample) = tokio::time::timeout(budget, pending).await {
                self.complete(sample.ok());
            }
        }
    }

    fn start(&mut self) -> bool {
        if let Some(pending) = &mut self.pending {
            match pending.try_recv() {
                Ok(sample) => self.complete(Some(sample)),
                Err(oneshot::error::TryRecvError::Closed) => self.complete(None),
                Err(oneshot::error::TryRecvError::Empty) => return false,
            }
        }
        let (tx, rx) = oneshot::channel();
        let mut scanner = std::mem::take(&mut self.scanner);
        tokio::task::spawn_blocking(move || {
            let usage = scanner.read();
            let _ = tx.send((scanner, usage));
        });
        self.pending = Some(rx);
        true
    }

    fn complete(&mut self, result: Option<Sample>) {
        self.pending = None;
        if let Some((scanner, usage)) = result {
            self.scanner = scanner;
            if let Some(usage) = usage {
                self.last = usage;
            }
        } else {
            eprintln!("disk sampling worker stopped before returning a reading");
        }
    }
}

#[derive(Default)]
struct Scanner {
    rows: Vec<libc::statfs>,
    warned: HashSet<Box<[u8]>>,
}

impl Scanner {
    fn read(&mut self) -> Option<Usage> {
        let table = mount_table(&mut self.rows);
        let rows = match table {
            Some([]) | None => return self.root_fallback(),
            Some(rows) => rows,
        };
        let mounts = visible_mounts(rows.iter().filter_map(Mount::from_stat));
        let empty = mounts.is_empty();
        let mut total = 0u64;
        let mut used = 0u64;
        let mut sources = HashSet::new();
        let mut read_any = false;
        for mount in mounts {
            let source = mount.source_key();
            if sources.contains(&source) {
                continue;
            }
            match stat(mount.path) {
                Ok(row)
                    if Mount::from_stat(&row)
                        .is_some_and(|fresh| fresh.source_key() == source && fresh.eligible()) =>
                {
                    total = total.saturating_add(row.f_blocks.saturating_mul(row.f_bsize));
                    used = used
                        .saturating_add(row.f_blocks.saturating_sub(row.f_bfree).saturating_mul(row.f_bsize));
                    sources.insert(source);
                    self.warned.remove(mount.path.to_bytes());
                    read_any = true;
                }
                Ok(_) => {}
                Err(error) => warn_mount(&mut self.warned, mount.path, &error),
            }
        }
        if !read_any && rows.iter().filter_map(Mount::from_stat).all(|m| m.path != c"/") {
            return self.root_fallback();
        }
        // Keep a prior reading during a filesystem error. An actual empty
        // table of eligible filesystems yields zero rather than a stale total.
        (read_any || empty).then_some((total, used))
    }

    fn root_fallback(&mut self) -> Option<Usage> {
        match stat(c"/") {
            Ok(row) => {
                self.warned.remove(b"/".as_slice());
                let root = Mount::from_stat(&row)?;
                if !root.local || (root.fstype != b"nullfs" && !root.eligible()) {
                    return Some((0, 0));
                }
                Some((
                    row.f_blocks.saturating_mul(row.f_bsize),
                    row.f_blocks.saturating_sub(row.f_bfree).saturating_mul(row.f_bsize),
                ))
            }
            Err(error) => {
                warn_mount(&mut self.warned, c"/", &error);
                None
            }
        }
    }
}

fn warn_mount(warned: &mut HashSet<Box<[u8]>>, path: &CStr, error: &io::Error) {
    if warned.insert(path.to_bytes().into()) {
        eprintln!("mount {:?} could not be read ({error}); its capacity is unavailable", path);
    }
}

fn mount_table(buffer: &mut Vec<libc::statfs>) -> Option<&[libc::statfs]> {
    buffer.clear();
    let mut count = buffer.capacity().max(8);
    loop {
        buffer.try_reserve_exact(count).ok()?;
        let bytes = libc::c_long::try_from(count.checked_mul(size_of::<libc::statfs>())?).ok()?;
        // SAFETY: The storage is aligned for statfs and has room for count
        // records. MNT_NOWAIT reads cached rows before we consider doing I/O.
        let n = unsafe { libc::getfsstat(buffer.as_mut_ptr(), bytes, libc::MNT_NOWAIT) };
        let n = usize::try_from(n).ok()?;
        if n < count {
            // SAFETY: A successful getfsstat initialized exactly n records.
            unsafe { buffer.set_len(n) };
            return Some(buffer);
        }
        count = count.checked_mul(2)?;
    }
}

fn stat(path: &CStr) -> io::Result<libc::statfs> {
    let mut row = std::mem::MaybeUninit::uninit();
    // SAFETY: path is terminated and row is writable native statfs storage.
    if unsafe { libc::statfs(path.as_ptr(), row.as_mut_ptr()) } == 0 {
        // SAFETY: statfs initializes row on success.
        Ok(unsafe { row.assume_init() })
    } else {
        Err(io::Error::last_os_error())
    }
}

#[derive(Clone, Copy)]
struct Mount<'a> {
    path: &'a CStr,
    source: &'a [u8],
    fstype: &'a [u8],
    local: bool,
}

impl<'a> Mount<'a> {
    fn from_stat(row: &'a libc::statfs) -> Option<Self> {
        Some(Self {
            path: field(&row.f_mntonname)?,
            source: field(&row.f_mntfromname)?.to_bytes(),
            fstype: field(&row.f_fstypename)?.to_bytes(),
            local: row.f_flags & libc::MNT_LOCAL != 0,
        })
    }

    fn eligible(&self) -> bool {
        const SKIP: &[&[u8]] = &[
            b"devfs",
            b"procfs",
            b"fdescfs",
            b"tmpfs",
            b"nullfs",
            b"linprocfs",
            b"linsysfs",
            b"unionfs",
            b"fusefs",
            b"autofs",
            b"nfs",
            b"nfs4",
            b"cifs",
            b"smbfs",
            b"kdevfs",
            b"pseudofs",
        ];
        self.local && !SKIP.contains(&self.fstype) && !(self.fstype == b"zfs" && self.source.contains(&b'@'))
    }

    fn source_key(&self) -> (bool, &'a [u8]) {
        if self.fstype == b"zfs" {
            let end = self.source.iter().position(|byte| *byte == b'/').unwrap_or(self.source.len());
            (true, &self.source[..end])
        } else {
            (false, self.source)
        }
    }
}

fn field(chars: &[libc::c_char]) -> Option<&CStr> {
    // SAFETY: u8 and c_char have the same layout. We read only this array.
    let bytes = unsafe { std::slice::from_raw_parts(chars.as_ptr().cast::<u8>(), chars.len()) };
    CStr::from_bytes_until_nul(bytes).ok()
}

fn visible_mounts<'a>(mounts: impl DoubleEndedIterator<Item = Mount<'a>>) -> Vec<Mount<'a>> {
    let mut visited = HashSet::new();
    let mut selected: Vec<_> = mounts.rev().filter(|m| visited.insert(m.path) && m.eligible()).collect();
    // Restore mount order so the root dataset usually represents its pool.
    selected.reverse();
    selected
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn a_busy_mount_keeps_the_last_capacity_and_does_not_hold_up_reports() {
        let (tx, rx) = oneshot::channel();
        let mut disk = Disk { pending: Some(rx), last: (100, 87), ..Disk::default() };
        let started = tokio::time::Instant::now();
        assert_eq!(disk.initial().await, (100, 87));
        assert_eq!(started.elapsed(), Duration::from_millis(250));
        let started = tokio::time::Instant::now();
        assert_eq!(disk.sample().await, (100, 87));
        assert!(started.elapsed().is_zero());
        assert!(tx.send((Scanner::default(), Some((200, 128)))).is_ok());
    }

    #[test]
    fn mount_selection_excludes_snapshots_remote_storage_and_covered_local_mounts() {
        let rows = [
            Mount { path: c"/", source: b"tank/ROOT/default", fstype: b"zfs", local: true },
            Mount { path: c"/snapshot", source: b"tank@old", fstype: b"zfs", local: true },
            Mount { path: c"/backup", source: b"server:/data", fstype: b"nfs", local: false },
            Mount { path: c"/covered", source: b"/dev/da0", fstype: b"ufs", local: true },
            Mount { path: c"/covered", source: b"tmpfs", fstype: b"tmpfs", local: true },
            Mount { path: c"/data", source: b"tank/data", fstype: b"zfs", local: true },
        ];
        let mounts = visible_mounts(rows.into_iter());
        let candidates: Vec<_> = mounts.iter().map(|m| m.path).collect();
        assert_eq!(candidates, [c"/", c"/data"]);
        assert_eq!(mounts[0].source_key(), mounts[1].source_key());
    }
}
