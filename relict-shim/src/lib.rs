//! Host-testable Darwin dispatch. Adapters own register capture and ABI writeback.
#![deny(unsafe_code)]

use core_sandbox::vfs::normalize_guest_path;
use std::collections::BTreeMap;
use std::ops::Range;
use std::path::PathBuf;

mod descriptors;
use descriptors::{DescriptorTable, OpenFileDescription};

pub const GUEST_BASE: u64 = 0x10000;
pub const PAGE_SIZE: usize = 16384;
const LIMIT: usize = 1024 * 1024;
const MAX_FDS: u64 = 256;
const MAX_LOG: usize = 64;
const EINVAL: u32 = 22;
const EFAULT: u32 = 14;
const EBADF: u32 = 9;
const ENOENT: u32 = 2;
const ENOMEM: u32 = 12;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Call {
    pub number: i32,
    pub args: [u64; 8],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Outcome {
    BsdOk(u64),
    BsdError(u32),
    Mach(u32),
    AbsoluteTime(u64),
    Exit(u8),
    Unsupported(i32),
    Exited,
}

pub const DARWIN_ENOSYS: u32 = 78;
pub const DARWIN_EPERM: u32 = 1;
pub const ARM64_CARRY: u64 = 1 << 29;
const KERN_INVALID_ARGUMENT: u32 = 4;
const KERN_INVALID_NAME: u32 = 15;
const KERN_INVALID_RIGHT: u32 = 17;
const MACH_SEND_INVALID_DEST: u32 = 0x10000003;
const MACH_PORT_NULL: u32 = 0;
const MACH_PORT_DEAD: u32 = u32::MAX;
const TASK_SELF_NAME: u32 = 1;
const FIXTURE_THREAD_ID: u64 = 1;

// Known privileged BSD operations in the scoped XNU table. Fall-through for
// any other unimplemented selector is fail-closed as well.
const PRIVILEGED: &[i32] = &[
    23, 50, 51, 55, 61, 80, 85, 122, 140, 159, 167, 181, 182, 183, 351, 359, 424, 439, 518, 526,
    527,
];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Arm64Reply {
    Bsd { x0: u64, x1: u64, pstate: u64 },
    Mach { x0: u64 },
    Stop,
}

impl Outcome {
    /// BSD writes x0/x1 and only updates carry. Mach writes x0 only.
    /// A stopped guest has no register reply and cannot resume.
    pub fn arm64_reply(self, pstate: u64) -> Arm64Reply {
        let bsd = |x0, error| Arm64Reply::Bsd {
            x0,
            x1: 0,
            pstate: (pstate & !ARM64_CARRY) | if error { ARM64_CARRY } else { 0 },
        };
        match self {
            Self::BsdOk(value) => bsd(value, false),
            Self::BsdError(errno) => bsd(u64::from(errno), true),
            Self::AbsoluteTime(ticks) => Arm64Reply::Mach { x0: ticks },
            Self::Mach(value) => Arm64Reply::Mach {
                x0: u64::from(value),
            },
            Self::Unsupported(number) if number < 0 => Arm64Reply::Mach {
                x0: u64::from(KERN_INVALID_ARGUMENT),
            },
            Self::Unsupported(_) => bsd(u64::from(DARWIN_ENOSYS), true),
            Self::Exit(_) | Self::Exited => Arm64Reply::Stop,
        }
    }
}

/// A normalized call boundary for any interception adapter.
pub trait Dispatcher {
    fn dispatch(&mut self, call: Call) -> Outcome;
}

struct ThreadSendRight {
    name: u32,
    refs: u16,
}

/// Names belong to one simulated task. Reply names grow up from the bottom
/// of the free interval, thread names grow down from the top. This identifies
/// issued reply names without a table and keeps stale thread names retired.
struct PortNamespace {
    next_names: Range<u32>,
    thread_send: Option<ThreadSendRight>,
}

impl Default for PortNamespace {
    fn default() -> Self {
        Self {
            next_names: TASK_SELF_NAME + 1..MACH_PORT_DEAD,
            thread_send: None,
        }
    }
}

impl PortNamespace {
    // XNU ipc_tt.c: mach_reply_port allocates in the caller's IPC space and
    // returns MACH_PORT_NULL on failure.
    fn allocate_reply(&mut self) -> u32 {
        self.next_names.next().unwrap_or(MACH_PORT_NULL)
    }

    // XNU ipc_tt.c copies a send right for the current thread into the
    // current task. Copyout coalesces refs by name (ipc_right_copyout).
    fn thread_self(&mut self) -> u32 {
        if let Some(right) = self.thread_send.as_mut() {
            right.refs = right.refs.saturating_add(1);
            return right.name;
        }
        let Some(name) = self.next_names.next_back() else {
            return MACH_PORT_NULL;
        };
        self.thread_send = Some(ThreadSendRight { name, refs: 1 });
        name
    }

    fn deallocate_thread_send(&mut self, target: u32, name: u32) -> u32 {
        // The XNU trap accepts the current task only; it checks the target
        // before mach_port_deallocate handles the reserved no-op names.
        if target != TASK_SELF_NAME {
            return MACH_SEND_INVALID_DEST;
        }
        if matches!(name, MACH_PORT_NULL | MACH_PORT_DEAD) {
            return 0;
        }
        if name == TASK_SELF_NAME || (TASK_SELF_NAME + 1..self.next_names.start).contains(&name) {
            // Task identity is reserved; reply names are receive-only.
            return KERN_INVALID_RIGHT;
        }
        let Some(right) = self.thread_send.as_mut().filter(|right| right.name == name) else {
            return KERN_INVALID_NAME;
        };
        if right.refs == 1 {
            self.thread_send = None;
        } else if right.refs < u16::MAX {
            // XNU ipc_right_dealloc leaves a pegged refcount at maximum.
            right.refs -= 1;
        }
        0
    }
}

// XNU 4570 bsd/sys/stat.h: ARM64 __DARWIN_STRUCT_STAT64, little endian.
const STAT64_SIZE: usize = 144;
const CACHE_PATHS: [&str; 4] = [
    "/System/Library/Caches/com.apple.dyld/enable-dylibs-to-override-cache",
    "/System/Library/Caches/com.apple.dyld/dyld_shared_cache_arm64.development",
    "/System/Library/Caches/com.apple.dyld/dyld_shared_cache_arm64",
    "/System/Library/Caches/com.apple.dyld/no-dyld2-accelerator-tables",
];

pub struct Kernel {
    cache_stats: BTreeMap<PathBuf, Option<[u8; STAT64_SIZE]>>,
    files: BTreeMap<PathBuf, Vec<u8>>,
    fds: DescriptorTable,
    memory: BTreeMap<u64, Vec<u8>>,
    next_address: u64,
    mapped_bytes: usize,
    exited: bool,
    sugid: bool,
    ports: PortNamespace,
    unsupported: BTreeMap<i32, u64>,
    unsupported_overflow: u64,
}

impl Default for Kernel {
    fn default() -> Self {
        let mut files = BTreeMap::new();
        let mut fds = DescriptorTable::default();
        for fd in 0..=2 {
            // NUL makes this key unreachable through the guest path normalizer.
            let path = stdio_path(fd);
            files.insert(path.clone(), Vec::new());
            fds.insert(OpenFileDescription {
                path,
                cursor: 0,
                flags: u64::from(fd != 0),
            })
            .expect("initial stdio descriptors fit");
        }
        Self {
            cache_stats: BTreeMap::new(),
            files,
            fds,
            memory: BTreeMap::from([(GUEST_BASE, vec![0; PAGE_SIZE])]),
            next_address: GUEST_BASE + PAGE_SIZE as u64,
            mapped_bytes: 0,
            exited: false,
            sugid: false,
            ports: PortNamespace::default(),
            unsupported: BTreeMap::new(),
            unsupported_overflow: 0,
        }
    }
}

fn stdio_path(fd: u64) -> PathBuf {
    PathBuf::from(format!("\0stdio-{fd}"))
}

type Handler = fn(&mut Kernel, [u64; 8]) -> Outcome;
const HANDLERS: &[(i32, Handler)] = &[
    (-28, |_, _| Outcome::Mach(TASK_SELF_NAME)), // task_self_trap
    (-27, |k, _| Outcome::Mach(k.ports.thread_self())), // thread_self_trap
    (-26, |k, _| Outcome::Mach(k.ports.allocate_reply())), // mach_reply_port
    (-18, |k, a| {
        // mach_port_name_t is a 32-bit word even on ARM64.
        Outcome::Mach(k.ports.deallocate_thread_send(a[0] as u32, a[1] as u32))
    }),
    // XNU 4570 arm64/sleh.c: -3 returns a full-width counter in x0.
    (-3, |_, _| {
        use std::sync::OnceLock;
        use std::time::Instant;
        // One monotonic epoch shared by all fixture tasks in this supervisor.
        static EPOCH: OnceLock<Instant> = OnceLock::new();
        let elapsed = EPOCH.get_or_init(Instant::now).elapsed();
        Outcome::AbsoluteTime(d10_ticks(elapsed))
    }),
    (1, |k, a| {
        k.exited = true;
        Outcome::Exit(a[0] as u8)
    }),
    (3, |k, a| bsd(k.read(a))),
    (4, |k, a| bsd(k.write(a))),
    (5, |k, a| bsd(k.open(a))),
    (6, |k, a| bsd(k.fds.close(a[0]))),
    (20, |_, _| Outcome::BsdOk(1)),
    (41, |k, a| bsd(k.fds.dup(a[0]))),
    (73, |k, a| bsd(k.unmap(a))),
    // No authenticated process record exists yet. Never write a status
    // word for an untrusted process or grant access to other processes.
    (169, |_, a| match a[1] {
        0 => Outcome::BsdError(DARWIN_EPERM),
        _ => Outcome::BsdError(EINVAL),
    }),
    (197, |k, a| bsd(k.map(a))),
    // XNU 4570 bsd/kern/kern_prot.c: issetugid reads the process P_SUGID bit.
    (327, |k, _| Outcome::BsdOk(u64::from(k.sugid))),
    (338, |k, a| bsd(k.stat64(a))),
    // BSD thread_selfid returns the sole fixture thread's ID, not a port.
    (372, |_, _| Outcome::BsdOk(FIXTURE_THREAD_ID)),
];

fn d10_ticks(elapsed: std::time::Duration) -> u64 {
    // 24 MHz, rounded down once. Widen before multiplying.
    (elapsed.as_nanos() * 24 / 1000) as u64
}

#[test]
fn absolute_time_keeps_all_counter_bits() {
    use std::time::Duration;
    let ticks = d10_ticks(Duration::new(200, 125));
    assert_eq!(ticks, 4_800_000_003);
    assert_eq!(
        Outcome::AbsoluteTime(ticks).arm64_reply(ARM64_CARRY),
        Arm64Reply::Mach { x0: ticks }
    );
}

fn bsd(result: Result<u64, u32>) -> Outcome {
    match result {
        Ok(value) => Outcome::BsdOk(value),
        Err(errno) => Outcome::BsdError(errno),
    }
}

impl Dispatcher for Kernel {
    fn dispatch(&mut self, call: Call) -> Outcome {
        if self.exited {
            return Outcome::Exited;
        }
        if PRIVILEGED.binary_search(&call.number).is_ok() {
            return Outcome::BsdError(DARWIN_EPERM);
        }
        match HANDLERS.binary_search_by_key(&call.number, |entry| entry.0) {
            Ok(index) => HANDLERS[index].1(self, call.args),
            Err(_) => {
                if let Some(count) = self.unsupported.get_mut(&call.number) {
                    *count = count.saturating_add(1);
                } else if self.unsupported.len() < MAX_LOG {
                    self.unsupported.insert(call.number, 1);
                } else {
                    self.unsupported_overflow = self.unsupported_overflow.saturating_add(1);
                }
                Outcome::Unsupported(call.number)
            }
        }
    }
}

impl Kernel {
    /// Start with a read-only cache inventory. Each record is one presence
    /// byte followed by a Darwin stat64 (zero-filled for confirmed absence).
    /// Order: override marker, development cache, regular cache, accelerator opt-out.
    pub fn with_cache_metadata(records: &[u8]) -> Result<Self, u32> {
        let stride = 1 + STAT64_SIZE;
        if records.len() != CACHE_PATHS.len() * stride {
            return Err(EINVAL);
        }
        let mut kernel = Self::default();
        for (name, record) in CACHE_PATHS.iter().zip(records.chunks_exact(stride)) {
            let path = normalize_guest_path(name).map_err(|_| EINVAL)?;
            let data = match record[0] {
                0 if record[1..].iter().all(|byte| *byte == 0) => None,
                1 => Some(record[1..].try_into().map_err(|_| EINVAL)?),
                _ => return Err(EINVAL),
            };
            kernel.cache_stats.insert(path, data);
        }
        Ok(kernel)
    }

    fn stat64(&mut self, [address, output, ..]: [u64; 8]) -> Result<u64, u32> {
        let path = self.path(address)?;
        // An incomplete inventory is not evidence that an arbitrary file is absent.
        let record = self.cache_stats.get(&path).ok_or(DARWIN_ENOSYS)?.ok_or(ENOENT)?;
        self.put_guest_bytes(output, &record)?;
        Ok(0)
    }

    /// Record a set-ID launch, inherited taint, or a successful guest
    /// credential change. Restoring the original IDs does not clear P_SUGID.
    /// Denied operations must not trigger this host-side notification.
    pub fn mark_credential_change(&mut self) {
        self.sugid = true;
    }

    /// Bytes captured by the original stdout or stderr stream, even if the
    /// descriptor was duplicated, closed, or reassigned.
    pub fn output(&self, fd: u64) -> Option<&[u8]> {
        if !matches!(fd, 1 | 2) {
            return None;
        }
        self.files.get(&stdio_path(fd)).map(Vec::as_slice)
    }

    /// One in-memory entry per tracked selector. No host I/O, no eviction.
    /// After saturation, occurrences of new selectors count toward overflow.
    pub fn unsupported_log(&self) -> &BTreeMap<i32, u64> {
        &self.unsupported
    }

    pub fn unsupported_overflow(&self) -> u64 {
        self.unsupported_overflow
    }

    fn io_length(count: u64) -> Result<usize, u32> {
        usize::try_from(count)
            .ok()
            .filter(|n| *n <= isize::MAX as usize)
            .ok_or(EINVAL)
    }

    fn region(&self, address: u64) -> Result<(u64, usize), u32> {
        let (&base, _) = self.memory.range(..=address).next_back().ok_or(EFAULT)?;
        Ok((base, usize::try_from(address - base).map_err(|_| EFAULT)?))
    }

    pub fn guest_bytes(&self, address: u64, length: usize) -> Result<&[u8], u32> {
        let (base, offset) = self.region(address)?;
        let end = offset.checked_add(length).ok_or(EFAULT)?;
        self.memory[&base].get(offset..end).ok_or(EFAULT)
    }

    pub fn put_guest_bytes(&mut self, address: u64, bytes: &[u8]) -> Result<(), u32> {
        let (base, offset) = self.region(address)?;
        let end = offset.checked_add(bytes.len()).ok_or(EFAULT)?;
        self.memory
            .get_mut(&base)
            .ok_or(EFAULT)?
            .get_mut(offset..end)
            .ok_or(EFAULT)?
            .copy_from_slice(bytes);
        Ok(())
    }

    fn path(&self, address: u64) -> Result<PathBuf, u32> {
        let (base, offset) = self.region(address)?;
        let tail = self.memory[&base].get(offset..).ok_or(EFAULT)?;
        let end = tail
            .iter()
            .take(1024)
            .position(|b| *b == 0)
            .ok_or(if tail.len() < 1024 { EFAULT } else { 63_u32 })?;
        let raw = std::str::from_utf8(&tail[..end]).map_err(|_| EINVAL)?;
        let path = normalize_guest_path(raw).map_err(|_| EINVAL)?;
        if path.as_os_str().is_empty() {
            return Err(21); // EISDIR
        }
        Ok(path)
    }

    fn open(&mut self, [address, flags, ..]: [u64; 8]) -> Result<u64, u32> {
        const CREAT: u64 = 0x200;
        const TRUNC: u64 = 0x400;
        let access = flags & 3;
        if access == 3 || flags & !(3 | CREAT | TRUNC) != 0 || (flags & TRUNC != 0 && access == 0) {
            return Err(EINVAL);
        }
        let path = self.path(address)?;
        if let Some(record) = self.cache_stats.get(&path) {
            if access != 0 || flags & (CREAT | TRUNC) != 0 {
                return Err(30); // EROFS: guest writes must not shadow the inventory.
            }
            return Err(if record.is_some() { DARWIN_ENOSYS } else { ENOENT });
        }
        if !self.files.contains_key(&path) && flags & CREAT == 0 {
            return Err(ENOENT);
        }
        // Limit fixture state independently of guest-provided addresses and lengths.
        if !self.files.contains_key(&path) && self.files.len() >= 64 {
            return Err(28); // ENOSPC
        }
        // An exhausted descriptor table must not create or truncate the file.
        let fd = self.fds.insert(OpenFileDescription {
            path: path.clone(),
            cursor: 0,
            flags: access,
        })?;
        let bytes = self.files.entry(path).or_default();
        if flags & TRUNC != 0 {
            bytes.clear();
        }
        Ok(fd)
    }

    fn read(&mut self, [fd, address, count, ..]: [u64; 8]) -> Result<u64, u32> {
        let descriptor = self.fds.get(fd).filter(|d| d.flags != 1).ok_or(EBADF)?;
        let count = Self::io_length(count)?;
        if count == 0 {
            return Ok(0);
        }
        self.guest_bytes(address, count)?;
        let file = self.files.get(&descriptor.path).ok_or(ENOENT)?;
        let start = descriptor.cursor.min(file.len());
        let length = count.min(file.len() - start);
        if length != 0 {
            let bytes = file[start..start + length].to_vec();
            self.put_guest_bytes(address, &bytes)?;
            self.fds.get_mut(fd).ok_or(EBADF)?.cursor += length;
        }
        Ok(length as u64)
    }

    fn write(&mut self, [fd, address, count, ..]: [u64; 8]) -> Result<u64, u32> {
        let descriptor = self.fds.get(fd).filter(|d| d.flags != 0).ok_or(EBADF)?;
        if count == 0 {
            return Ok(0);
        }
        let length = Self::io_length(count)?;
        let bytes = self.guest_bytes(address, length)?;
        let start = descriptor.cursor;
        let end = start
            .checked_add(length)
            .filter(|end| *end <= LIMIT)
            .ok_or(28_u32)?;
        let bytes = bytes.to_vec();
        let file = self.files.get_mut(&descriptor.path).ok_or(ENOENT)?;
        file.resize(file.len().max(end), 0);
        file[start..end].copy_from_slice(&bytes);
        self.fds.get_mut(fd).ok_or(EBADF)?.cursor = end;
        Ok(count)
    }

    fn page_length(length: u64) -> Result<usize, u32> {
        let length = usize::try_from(length).map_err(|_| EINVAL)?;
        if length == 0 {
            return Err(EINVAL);
        }
        length
            .checked_add(PAGE_SIZE - 1)
            .map(|n| n & !(PAGE_SIZE - 1))
            .ok_or(EINVAL)
    }

    fn map(&mut self, [hint, len, prot, flags, fd, offset, ..]: [u64; 8]) -> Result<u64, u32> {
        // Model only anonymous, private read/write mappings; no host VM operations.
        if hint != 0 || prot != 3 || flags != 0x1002 || fd as u32 != u32::MAX || offset != 0 {
            return Err(EINVAL);
        }
        let length = Self::page_length(len)?;
        if length > LIMIT - self.mapped_bytes {
            return Err(ENOMEM);
        }
        let address = self.next_address;
        self.next_address = address.checked_add(length as u64).ok_or(ENOMEM)?;
        self.memory.insert(address, vec![0; length]);
        self.mapped_bytes += length;
        Ok(address)
    }

    fn unmap(&mut self, [address, len, ..]: [u64; 8]) -> Result<u64, u32> {
        let length = Self::page_length(len)?;
        if address % PAGE_SIZE as u64 != 0 {
            return Err(EINVAL);
        }
        let (base, offset) = self.region(address).map_err(|_| EINVAL)?;
        let end = offset.checked_add(length).ok_or(EINVAL)?;
        if base == GUEST_BASE || end > self.memory[&base].len() {
            return Err(EINVAL);
        }
        let mut region = self.memory.remove(&base).ok_or(EINVAL)?;
        if end < region.len() {
            self.memory.insert(base + end as u64, region.split_off(end));
        }
        if offset != 0 {
            region.truncate(offset);
            self.memory.insert(base, region);
        }
        self.mapped_bytes -= length;
        Ok(0)
    }
}

// The fixture module exposes an integer-only C ABI; the dispatcher stays safe Rust.
#[cfg(feature = "fixture")]
#[allow(unsafe_code)]
mod fixture;

#[cfg(test)]
mod fixture_ipc;

#[cfg(test)]
mod port_namespace_tests {
    use super::*;

    #[test]
    fn exhausted_reply_space_never_returns_dead_or_reuses_a_name() {
        let mut ports = PortNamespace {
            next_names: MACH_PORT_DEAD - 1..MACH_PORT_DEAD,
            ..PortNamespace::default()
        };
        assert_eq!(ports.allocate_reply(), MACH_PORT_DEAD - 1);
        assert_eq!(ports.allocate_reply(), MACH_PORT_NULL);
        assert_eq!(ports.allocate_reply(), MACH_PORT_NULL);
    }
}
