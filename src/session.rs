//! Archive handle: bridges libunrar's pull-style header/process API onto rars'
//! push-style extraction by running the extraction on a worker thread that
//! pauses at every member until the caller decides what to do with it.

use crate::abi::*;
use crate::util::*;
use rars::{
    Archive, ArchiveFamily, ArchiveMember, ArchiveMemberDetail, ArchiveMemberHash,
    ArchiveReadOptions, ExtractionDecision, ExtractionErrorAction, StoredTimestamp, Timestamp,
};
use std::io::{BufWriter, Write};
use std::os::raw::{c_char, c_int, c_void};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;

enum Event {
    Member,
    Chunk(Vec<u8>),
    Failed(rars::Error),
    Done(Result<(), rars::Error>),
}

#[derive(Clone, Copy, PartialEq)]
enum Cmd {
    Skip,
    Extract,
}

struct Worker {
    cmd_tx: Sender<Cmd>,
    ack_tx: Sender<bool>,
    ev_rx: Receiver<Event>,
    join: Option<JoinHandle<()>>,
    password: Option<Vec<u8>>,
    consumed: usize,
    pending: Option<Event>,
    finished: bool,
}

impl Drop for Worker {
    fn drop(&mut self) {
        // Closing the channels makes the worker's next callback fail, ending it.
        let (dead_tx, _) = channel();
        self.cmd_tx = dead_tx;
        let (dead_ack, _) = channel();
        self.ack_tx = dead_ack;
        if let Some(j) = self.join.take() {
            let _ = j.join();
        }
    }
}

struct ChunkWriter {
    ev_tx: Sender<Event>,
    ack_rx: Arc<Mutex<Receiver<bool>>>,
}

impl Write for ChunkWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let aborted = || std::io::Error::other("extraction aborted");
        self.ev_tx
            .send(Event::Chunk(buf.to_vec()))
            .map_err(|_| aborted())?;
        // A poisoned lock means a panic already happened on the worker side;
        // report the write as aborted instead of panicking a second time.
        let ack = match self.ack_rx.lock() {
            Ok(g) => g,
            Err(_) => return Err(aborted()),
        };
        match ack.recv() {
            Ok(true) => Ok(buf.len()),
            _ => Err(aborted()),
        }
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn worker_main(
    archives: Vec<Archive>,
    password: Option<Vec<u8>>,
    solid: bool,
    max_allocate: u64,
    max_runtime: u64,
    start_cpu: u64,
    ev_tx: Sender<Event>,
    cmd_rx: Receiver<Cmd>,
    ack_rx: Receiver<bool>,
) {
    let mut options = ArchiveReadOptions::with_optional_password(password.as_deref())
        .with_max_rar50_buffered_member_bytes(0);
    if max_allocate > 0 {
        options = options.with_max_reader_workspace_bytes(max_allocate);
    }
    // MaxRuntime is enforced the way libunrar enforces it: with the process
    // CPU clock from open. rars has no wall-clock deadline, so a watch timer
    // polls `clock()` and cancels the extraction once the budget is
    // exhausted; rars then surfaces Error::Cancelled, which the caller maps
    // to ERAR_USER_LIMIT. The timer token outlives the options (they borrow
    // it) and the timer stops once the extraction returns.
    let runtime_token = if max_runtime > 0 {
        Some(rars::ReadCancellation::new())
    } else {
        None
    };
    let mut watchdog: Option<(Arc<AtomicBool>, std::thread::JoinHandle<()>)> = None;
    if let Some(token) = &runtime_token {
        options = options.with_cancellation(token);
        let stop = Arc::new(AtomicBool::new(false));
        let go = stop.clone();
        let timer = token.clone();
        if let Ok(join) = std::thread::Builder::new()
            .name("unrars-timer".into())
            .spawn(move || {
                while !go.load(Ordering::Relaxed) {
                    if crate::util::cpu_seconds().saturating_sub(start_cpu) >= max_runtime {
                        timer.cancel();
                    }
                    std::thread::sleep(std::time::Duration::from_millis(50));
                }
            })
        {
            watchdog = Some((stop, join));
        }
    }
    let ack_rx = Arc::new(Mutex::new(ack_rx));
    let ask = |ev_tx: &Sender<Event>| -> rars::Result<Cmd> {
        ev_tx
            .send(Event::Member)
            .map_err(|_| rars::Error::Cancelled)?;
        cmd_rx.recv().map_err(|_| rars::Error::Cancelled)
    };
    let writer = |ev_tx: &Sender<Event>| -> Box<dyn Write> {
        Box::new(ChunkWriter {
            ev_tx: ev_tx.clone(),
            ack_rx: ack_rx.clone(),
        })
    };
    let result = if archives.len() == 1 {
        let err_tx = ev_tx.clone();
        archives[0]
            .extract_with_control_and_errors(
                options,
                |m| {
                    Ok(match ask(&ev_tx)? {
                        Cmd::Extract => ExtractionDecision::Extract(writer(&ev_tx)),
                        Cmd::Skip if m.meta.is_directory || !solid => ExtractionDecision::Skip,
                        Cmd::Skip => ExtractionDecision::Extract(Box::new(std::io::sink())),
                    })
                },
                |_, e| {
                    let _ = err_tx.send(Event::Failed(e.clone()));
                    Ok(ExtractionErrorAction::Continue)
                },
            )
            .map(|_| ())
    } else {
        rars::extract_volumes_to_with_options(&archives, options, |_| {
            Ok(match ask(&ev_tx)? {
                Cmd::Extract => writer(&ev_tx),
                Cmd::Skip => Box::new(std::io::sink()) as Box<dyn Write>,
            })
        })
    };
    if let Some((stop, join)) = watchdog {
        stop.store(true, Ordering::Relaxed);
        let _ = join.join();
    }
    let _ = ev_tx.send(Event::Done(result));
}

pub struct Handle {
    pub arc_name: Vec<u8>,
    pub open_mode: u32,
    pub op_flags: u32,
    pub password: Option<Vec<u8>>,
    pub callback: UNRARCALLBACK,
    pub user_data: LPARAM,
    pub change_vol: CHANGEVOLPROC,
    pub process_data: PROCESSDATAPROC,
    archives: Vec<Archive>,
    headers: Vec<ArchiveMember>,
    /// Parallel to `headers`: RAR 5 service blocks are listed but never extracted.
    service: Vec<bool>,
    members: Vec<ArchiveMember>,
    worker_index: Vec<usize>,
    ordinal: Vec<Option<usize>>,
    legacy_flags: Vec<Option<u16>>,
    volume_paths: Vec<Vec<u8>>,
    header_volume: Vec<usize>,
    header_end_volume: Vec<usize>,
    notified: usize,
    poison: Option<c_int>,
    /// Cap on bytes written to disk by this handle; zero means unlimited.
    pub max_disk_write: u64,
    disk_written: u64,
    /// Cap on reader workspace bytes; zero means unlimited. Maps to rars'
    /// `max_reader_workspace_bytes` (decoder/model state and staging, not a
    /// whole-process or dictionary budget).
    pub max_allocate: u64,
    /// Cap on total extraction CPU time in seconds; zero means unlimited.
    pub max_runtime: u64,
    /// `cpu_seconds()` when `max_runtime` was set at open, the budget start.
    pub start_cpu: u64,
    /// The source archive's Mark of the Web stamp content, read from its file
    /// at open; `None` when it has none or the platform has no such mark.
    /// Returned to the caller and stamped on each file this handle extracts.
    pub motw: Option<Vec<u8>>,
    /// True once the `MaxRuntime` budget was exhausted; further operations
    /// fail immediately with `ERAR_USER_LIMIT`.
    runtime_exceeded: bool,
    cut_tail: bool,
    no_main: bool,
    deferred_open: bool,
    volume_missing: bool,
    solid: bool,
    volumes_loaded: bool,
    cursor: usize,
    current: Option<usize>,
    worker: Option<Worker>,
    abort_code: Option<c_int>,
}

pub struct Header {
    pub name: Vec<u8>,
    pub flags: u32,
    pub pack_size: u64,
    pub unp_size: u64,
    pub host_os: u32,
    pub crc: u32,
    pub file_time: u32,
    pub unp_ver: u32,
    pub method: u32,
    pub attr: u32,
    pub dict_kb: u32,
    pub hash_type: u32,
    pub hash: [u8; 32],
    pub redir_type: u32,
    pub redir_name: Vec<u8>,
    pub dir_target: u32,
    pub mtime: u64,
    pub ctime: u64,
    pub atime: u64,
}

#[cfg(unix)]
fn path_of(bytes: &[u8]) -> PathBuf {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;
    PathBuf::from(OsStr::from_bytes(bytes))
}

#[cfg(not(unix))]
fn path_of(bytes: &[u8]) -> PathBuf {
    PathBuf::from(String::from_utf8_lossy(bytes).into_owned())
}

/// Legacy (RAR 1.5-4.x) Unix symlinks store their target as the member payload.
/// Only HOST_UNIX records get this interpretation; BeOS uses Unix mode bits for
/// permissions but its payloads are ordinary files.
fn is_legacy_unix_symlink(m: &ArchiveMember) -> bool {
    m.meta.family == ArchiveFamily::Rar15To40
        && m.meta.host_os == Some(3)
        && m.meta.file_attr & !0o7777 == 0o120000
        && !m.meta.is_directory
}

fn archive_solid(a: &Archive) -> bool {
    match a {
        Archive::Rar13(x) => x.main.is_solid(),
        Archive::Rar15To40(x) => x.main.is_solid(),
        Archive::Rar50Plus(x) => x.main.is_solid(),
        _ => false,
    }
}

fn has_next_volume(a: &Archive) -> bool {
    if a.members().last().is_some_and(|m| m.meta.is_split_after) {
        return true;
    }
    match a {
        Archive::Rar50Plus(x) => x
            .blocks
            .iter()
            .any(|b| matches!(b, rars::rar50::Block::End(e) if e.has_next_volume())),
        Archive::Rar15To40(x) => x
            .blocks
            .iter()
            .any(|b| matches!(b, rars::rar15_40::Block::End(h) if h.has_next_volume())),
        _ => false,
    }
}

/// Presents a file followed by a long run of zero bytes, with an end-of-archive
/// block spliced in at `end_at`, so that an archive cut short inside a member
/// still parses; extracting that member then fails its integrity check
/// instead of the whole archive failing to open.
struct Completed {
    file: std::fs::File,
    len: u64,
    pos: u64,
    end_at: u64,
    end_block: &'static [u8],
    // Once parsing is over, reading the missing payload is an error.
    strict: Arc<AtomicBool>,
}

const PAD: u64 = 1 << 36;
const RAR5_END: &[u8] = &[0x1D, 0x77, 0x56, 0x51, 0x03, 0x05, 0x04, 0x00];
const RAR4_END: &[u8] = &[0xC4, 0x3D, 0x7B, 0x00, 0x40, 0x07, 0x00];

impl std::io::Read for Completed {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let total = self.len + PAD;
        if self.pos >= total {
            return Ok(0);
        }
        let want = buf.len().min((total - self.pos) as usize);
        let buf = &mut buf[..want];
        let n = if self.pos < self.len {
            let n = want.min((self.len - self.pos) as usize);
            std::io::Seek::seek(&mut self.file, std::io::SeekFrom::Start(self.pos))?;
            let n = std::io::Read::read(&mut self.file, &mut buf[..n])?;
            if n == 0 {
                return Err(std::io::ErrorKind::UnexpectedEof.into());
            }
            n
        } else {
            buf.fill(0);
            let end = self.end_at + self.end_block.len() as u64;
            if (self.pos < self.end_at || self.pos >= end) && self.strict.load(Ordering::Relaxed) {
                return Err(std::io::ErrorKind::UnexpectedEof.into());
            }
            if self.pos >= self.end_at && self.pos < end {
                want.min((end - self.pos) as usize)
            } else {
                want
            }
        };
        let end = self.end_at + self.end_block.len() as u64;
        for (i, byte) in buf[..n].iter_mut().enumerate() {
            let at = self.pos + i as u64;
            if at >= self.end_at && at < end {
                *byte = self.end_block[(at - self.end_at) as usize];
            }
        }
        self.pos += n as u64;
        Ok(n)
    }
}

impl std::io::Seek for Completed {
    fn seek(&mut self, to: std::io::SeekFrom) -> std::io::Result<u64> {
        let total = (self.len + PAD) as i128;
        let target = match to {
            std::io::SeekFrom::Start(n) => n as i128,
            std::io::SeekFrom::End(d) => total + d as i128,
            std::io::SeekFrom::Current(d) => self.pos as i128 + d as i128,
        };
        if target < 0 {
            return Err(std::io::ErrorKind::InvalidInput.into());
        }
        self.pos = target as u64;
        Ok(self.pos)
    }
}

/// Walks the block chain of a RAR 1.5-4.x archive and returns the offset at
/// which the (possibly truncated) chain stops, and whether a header was cut.
fn legacy_end_of_blocks(file: &mut std::fs::File, len: u64, verify: bool) -> Option<(u64, bool)> {
    use std::io::{Read, Seek, SeekFrom};
    let mut pos = 7u64;
    loop {
        let mut head = [0u8; 11];
        file.seek(SeekFrom::Start(pos)).ok()?;
        let avail = len.saturating_sub(pos).min(11) as usize;
        file.read_exact(&mut head[..avail]).ok()?;
        if avail < 7 {
            return Some((pos, avail > 0));
        }
        let kind = head[2];
        let flags = u16::from_le_bytes([head[3], head[4]]);
        let size = u64::from(u16::from_le_bytes([head[5], head[6]]));
        if kind == 0x7B || size < 7 {
            return Some((pos, false));
        }
        if pos + size > len {
            return Some((pos, true));
        }
        if verify {
            let mut block = vec![0u8; size as usize];
            file.seek(SeekFrom::Start(pos)).ok()?;
            file.read_exact(&mut block).ok()?;
            let crc = rars::crc32::crc32(&block[2..]) as u16;
            if crc != u16::from_le_bytes([block[0], block[1]]) {
                return Some((pos, true));
            }
        }
        let add = if flags & 0x8000 != 0 {
            u64::from(u32::from_le_bytes([head[7], head[8], head[9], head[10]]))
        } else {
            0
        };
        pos += size + add;
        if pos >= len {
            return Some((pos, false));
        }
    }
}

fn legacy_cut(path: &Path) -> bool {
    let Ok(mut file) = std::fs::File::open(path) else {
        return false;
    };
    let Ok(len) = file.metadata().map(|m| m.len()) else {
        return false;
    };
    let mut sig = [0u8; 7];
    if std::io::Read::read_exact(&mut file, &mut sig).is_err() || &sig != b"Rar!\x1a\x07\x00" {
        return false;
    }
    matches!(legacy_end_of_blocks(&mut file, len, false), Some((_, true)))
}

/// A minimal valid archive standing in for one whose first header is cut off.
fn empty_archive(rar5: bool) -> Option<Archive> {
    let mut bytes = Vec::new();
    if rar5 {
        bytes.extend_from_slice(b"Rar!\x1a\x07\x01\x00");
        let body = [3u8, 1, 0, 0];
        bytes.extend_from_slice(&rars::crc32::crc32(&body).to_le_bytes());
        bytes.extend_from_slice(&body);
        bytes.extend_from_slice(RAR5_END);
    } else {
        bytes.extend_from_slice(b"Rar!\x1a\x07\x00");
        let mut body = vec![0x73u8, 0, 0, 13, 0, 0, 0, 0, 0, 0, 0];
        body.truncate(11);
        let crc = rars::crc32::crc32(&body) as u16;
        bytes.extend_from_slice(&crc.to_le_bytes());
        bytes.extend_from_slice(&body);
        bytes.extend_from_slice(RAR4_END);
    }
    rars::ArchiveReader::read_owned(bytes).ok()
}

/// Retries a failed parse on a completed copy of a damaged archive, ending it
/// where the parser gave up.
fn open_damaged(
    path: &Path,
    options: ArchiveReadOptions<'_>,
    first: &rars::Error,
) -> Option<(Archive, u8)> {
    let mut file = std::fs::File::open(path).ok()?;
    let len = file.metadata().ok()?.len();
    let mut sig = [0u8; 8];
    std::io::Read::read_exact(&mut file, &mut sig).ok()?;
    let end_block = match &sig {
        [b'R', b'a', b'r', b'!', 0x1A, 0x07, 0x01, 0x00] => RAR5_END,
        [b'R', b'a', b'r', b'!', 0x1A, 0x07, 0x00, _] => RAR4_END,
        _ => return None,
    };
    let rar5 = end_block == RAR5_END;
    let corrupt_at = match first {
        rars::Error::AtArchiveOffset { offset, source }
            if !matches!(
                source.root_cause(),
                rars::Error::TooShort | rars::Error::Io(_)
            ) =>
        {
            Some(*offset as u64)
        }
        _ => None,
    };
    let (mut end_at, partial) = match corrupt_at {
        Some(at) => (at, true),
        None if rar5 => (len, false),
        None => legacy_end_of_blocks(
            &mut file,
            len,
            matches!(first, rars::Error::CrcMismatch { .. }),
        )?,
    };
    if !rar5 && end_at == 7 && partial {
        return empty_archive(false).map(|a| (a, 1));
    }
    for _ in 0..4 {
        let strict = Arc::new(AtomicBool::new(false));
        let source = Completed {
            strict: strict.clone(),
            file: file.try_clone().ok()?,
            len,
            pos: 0,
            end_at,
            end_block,
        };
        match rars::ArchiveReader::read_reader_with_options(source, options) {
            Ok(a) => {
                strict.store(true, Ordering::Relaxed);
                return Some((a, u8::from(partial)));
            }
            Err(rars::Error::AtArchiveOffset { offset, .. }) if offset as u64 != end_at => {
                end_at = offset as u64;
            }
            Err(_) => break,
        }
    }
    if rar5 {
        return empty_archive(true).map(|a| (a, if corrupt_at.is_some() { 1 } else { 2 }));
    }
    None
}

fn open_path(path: &Path, password: Option<&[u8]>) -> rars::Result<(Archive, u8)> {
    let options = ArchiveReadOptions::with_optional_password(password);
    let first = match rars::ArchiveReader::read_path_with_options(path, options) {
        Ok(a) => return Ok((a, u8::from(legacy_cut(path)))),
        Err(e) => e,
    };
    if !matches!(
        first.kind(),
        rars::ErrorKind::InvalidArchive | rars::ErrorKind::ChecksumMismatch
    ) {
        return Err(first);
    }
    open_damaged(path, options, &first).ok_or(first)
}

impl Handle {
    /// Reborrows a raw `RAR*` API handle as `&mut Handle`.
    ///
    /// This is the only place a raw handle pointer from the C ABI is turned
    /// back into a Rust reference, so its contract lives here rather than at
    /// every call site.
    ///
    /// # Safety
    /// `p` must be null, or a pointer previously returned by `open` (via
    /// `Box::into_raw`) that has not yet been consumed by the destructor path
    /// in `close`. It is returned null-checked, exactly like `RARCloseArchive`
    /// checks the same pointer.
    pub(crate) unsafe fn from_raw_mut<'a>(p: *mut c_void) -> Option<&'a mut Handle> {
        (p as *mut Handle).as_mut()
    }

    /// Opens the first volume, asking for a password if headers are encrypted.
    pub fn open(
        name: Vec<u8>,
        mode: u32,
        callback: UNRARCALLBACK,
        user_data: LPARAM,
        op_flags: u32,
        password: Option<Vec<u8>>,
    ) -> Result<Handle, c_int> {
        if mode > RAR_OM_LIST_INCSPLIT {
            return Err(ERAR_UNKNOWN);
        }
        // The Mark of the Web lives on the archive's own file, so it is read
        // before parsing, even when encrypted headers defer the open.
        let motw = crate::motw::zone_of(&path_of(&name));
        let mut h = Handle {
            arc_name: name,
            open_mode: mode,
            op_flags,
            password,
            callback,
            user_data,
            change_vol: None,
            process_data: None,
            archives: Vec::new(),
            headers: Vec::new(),
            service: Vec::new(),
            members: Vec::new(),
            worker_index: Vec::new(),
            ordinal: Vec::new(),
            legacy_flags: Vec::new(),
            volume_paths: Vec::new(),
            header_volume: Vec::new(),
            header_end_volume: Vec::new(),
            notified: 0,
            poison: None,
            max_disk_write: 0,
            disk_written: 0,
            max_allocate: 0,
            max_runtime: 0,
            start_cpu: 0,
            motw,
            runtime_exceeded: false,
            cut_tail: false,
            no_main: false,
            deferred_open: false,
            volume_missing: false,
            solid: false,
            volumes_loaded: false,
            cursor: 0,
            current: None,
            worker: None,
            abort_code: None,
        };
        // Encrypted headers without a password do not fail the open: as in
        // libunrar the password may still arrive via RARSetPassword, and the
        // failure surfaces from the first RARReadHeader instead.
        match h.open_first(true) {
            Ok(()) => {}
            Err(ERAR_MISSING_PASSWORD) => h.deferred_open = true,
            Err(code) => return Err(code),
        }
        Ok(h)
    }

    fn open_first(&mut self, ask: bool) -> Result<(), c_int> {
        let first = loop {
            match open_path(&path_of(&self.arc_name), self.password.as_deref()) {
                Ok((a, cut)) => {
                    self.cut_tail = cut == 1;
                    self.no_main = cut == 2;
                    break a;
                }
                Err(e)
                    if e.kind() == rars::ErrorKind::PasswordRequired && self.password.is_none() =>
                {
                    if !ask || !self.ask_password() {
                        return Err(ERAR_MISSING_PASSWORD);
                    }
                }
                Err(e) => return Err(map_error(&e, true)),
            }
        };
        self.archives.push(first);
        self.volume_paths.push(self.arc_name.clone());
        if !has_next_volume(&self.archives[0]) {
            self.finish_loading();
        }
        self.deferred_open = false;
        Ok(())
    }

    pub fn first_archive(&self) -> &Archive {
        &self.archives[0]
    }

    pub fn open_flags(&self) -> u32 {
        if self.archives.is_empty() {
            return ROADF_ENCHEADERS | ROADF_NEWNUMBERING;
        }
        match self.first_archive() {
            Archive::Rar50Plus(x) => {
                let m = &x.main;
                let mut f = if self.no_main { 0 } else { ROADF_NEWNUMBERING };
                if m.is_volume() {
                    f |= ROADF_VOLUME;
                    if m.volume_number.unwrap_or(0) == 0 {
                        f |= ROADF_FIRSTVOLUME;
                    }
                }
                if m.is_solid() {
                    f |= ROADF_SOLID;
                }
                if m.is_locked() {
                    f |= ROADF_LOCK;
                }
                if m.has_recovery_record() {
                    f |= ROADF_RECOVERY;
                }
                if m.encrypted_headers {
                    f |= ROADF_ENCHEADERS;
                }
                if self.comment().ok().flatten().is_some() {
                    f |= ROADF_COMMENT;
                }
                f
            }
            Archive::Rar15To40(x) => u32::from(x.main.flags) & 0x1ff,
            Archive::Rar13(x) => {
                if x.main.is_solid() {
                    ROADF_SOLID
                } else {
                    0
                }
            }
            _ => 0,
        }
    }

    fn ask_password(&mut self) -> bool {
        let Some(cb) = self.callback else {
            return false;
        };
        const CAP: usize = 128;
        let mut wide = [0u32; CAP];
        // SAFETY: `wide` is a caller-owned stack buffer that remains in scope
        // for the whole call; a conforming callback NUL-terminates within it.
        let r = unsafe {
            cb(
                UCM_NEEDPASSWORDW,
                self.user_data,
                wide.as_mut_ptr() as LPARAM,
                CAP as LPARAM,
            )
        };
        let mut pw: Option<Vec<u8>> = None;
        if r != -1 && wide[0] != 0 {
            let s: String = wide
                .iter()
                .take_while(|&&c| c != 0)
                .map(|&c| char::from_u32(c).unwrap_or('\u{fffd}'))
                .collect();
            pw = Some(s.into_bytes());
        } else if r != -1 {
            let mut buf = [0u8; CAP * 4];
            // SAFETY: as above; `buf` is in scope for the whole call and can
            // hold an 8-bit password up to CAP bytes plus its terminator.
            let r = unsafe {
                cb(
                    UCM_NEEDPASSWORD,
                    self.user_data,
                    buf.as_mut_ptr() as LPARAM,
                    CAP as LPARAM,
                )
            };
            if r != -1 && buf[0] != 0 {
                let n = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
                pw = Some(buf[..n].to_vec());
            }
        }
        match pw {
            Some(p) => {
                self.password = Some(p);
                true
            }
            None => false,
        }
    }

    fn volume_callback(&mut self, path: &mut Vec<u8>, mode: c_int) -> bool {
        const NM: usize = 2048;
        let mut buf = vec![0u8; NM];
        let n = path.len().min(NM - 1);
        buf[..n].copy_from_slice(&path[..n]);
        let ok = if let Some(cb) = self.callback {
            // As in libunrar, offer the wide message first; a client that
            // rejects it (-1) refuses the volume, otherwise the narrow one follows.
            let mut wide: Vec<wchar> = String::from_utf8_lossy(&buf[..n])
                .chars()
                .flat_map(|c| {
                    let mut b = [0; 2];
                    wide_encode(c, &mut b).to_vec()
                })
                .collect();
            wide.resize(wide.len().max(NM), 0);
            // SAFETY: `wide` is a live, writable buffer that stays valid until
            // the callback returns; `user_data` and `mode` are plain values.
            let wide_ok = (unsafe {
                cb(
                    UCM_CHANGEVOLUMEW,
                    self.user_data,
                    wide.as_mut_ptr() as LPARAM,
                    mode as LPARAM,
                )
            }) != -1;
            if wide_ok && mode == RAR_VOL_ASK {
                let len = wide.iter().position(|&c| c == 0).unwrap_or(NM);
                let new = wide_decode(&wide[..len]).into_bytes();
                if new != buf[..n] {
                    buf.fill(0);
                    let m = new.len().min(NM - 1);
                    buf[..m].copy_from_slice(&new[..m]);
                }
            }
            // SAFETY: `buf` is a live, writable buffer valid for the call.
            wide_ok
                && (unsafe {
                    cb(
                        UCM_CHANGEVOLUME,
                        self.user_data,
                        buf.as_mut_ptr() as LPARAM,
                        mode as LPARAM,
                    )
                }) != -1
        } else if let Some(p) = self.change_vol {
            // SAFETY: `buf` is a live, NUL-terminatable buffer valid for the call.
            unsafe { p(buf.as_mut_ptr() as *mut c_char, mode) != 0 }
        } else {
            mode != RAR_VOL_ASK
        };
        if ok && mode == RAR_VOL_ASK {
            let n = buf.iter().position(|&b| b == 0).unwrap_or(NM);
            *path = buf[..n].to_vec();
        }
        ok
    }

    /// Opens following volumes for extraction (or full split listing).
    fn load_volumes(&mut self) -> Result<(), c_int> {
        let mut path = self.arc_name.clone();
        while self.archives.last().is_some_and(has_next_volume) {
            let text = String::from_utf8_lossy(&path).into_owned();
            let candidates = next_volume_names(&text);
            // Take the candidate that names an existing volume (the non-free
            // unrar probes the schemes in order); otherwise ask for the most
            // likely name, which the callback may rename.
            let Some(next) = candidates
                .iter()
                .find(|c| path_of(c.as_bytes()).exists())
                .cloned()
                .or_else(|| candidates.first().cloned())
            else {
                break;
            };
            path = next.into_bytes();
            while !path_of(&path).exists() {
                if !self.volume_callback(&mut path, RAR_VOL_ASK) {
                    return Err(ERAR_EOPEN);
                }
            }
            let archive = loop {
                match open_path(&path_of(&path), self.password.as_deref()) {
                    Ok((a, cut)) => {
                        self.cut_tail |= cut == 1;
                        break a;
                    }
                    Err(e)
                        if e.kind() == rars::ErrorKind::PasswordRequired
                            && self.password.is_none() =>
                    {
                        if !self.ask_password() {
                            return Err(ERAR_MISSING_PASSWORD);
                        }
                    }
                    Err(e) => return Err(map_error(&e, true)),
                }
            };
            self.archives.push(archive);
            self.volume_paths.push(path.clone());
        }
        Ok(())
    }

    // Only RAR 5 can tell a wrong password from damaged data.
    fn process_error(&self, e: &rars::Error) -> c_int {
        match map_error(e, false) {
            ERAR_BAD_PASSWORD if !matches!(self.first_archive(), Archive::Rar50Plus(_)) => {
                ERAR_BAD_DATA
            }
            code => code,
        }
    }

    /// An extraction error observed by the worker, mapped to a DLL code and
    /// remembering when the `MaxRuntime` budget was the cause (rars reports
    /// a timer cancellation as `Error::Cancelled`).
    fn limit_code(&mut self, e: &rars::Error) -> c_int {
        if let Some(code) = budget_error(e, self.max_runtime, self.max_allocate) {
            if self.max_runtime > 0 && e.kind() == rars::ErrorKind::Cancelled {
                self.runtime_exceeded = true;
            }
            return code;
        }
        self.process_error(e)
    }

    /// Whether a RAR 5 member's dictionary size is within libunrar's default
    /// 4 GiB ceiling, asking the `UCM_LARGEDICT` callback when it is not. Only
    /// a callback that returns 1 grants the allocation; lacking a callback the
    /// extraction is refused with `ERAR_LARGE_DICT`, exactly as libunrar does.
    fn large_dict_allowed(&mut self, m: &ArchiveMember) -> bool {
        let Some(cb) = self.callback else {
            return false;
        };
        // P1/P2 are the required and limit dictionary sizes in KiB.
        let dict_kb = (member_dict_bytes(m) / 1024).max(1) as LPARAM;
        let limit_kb = (DEFAULT_DICT_LIMIT_BYTES / 1024) as LPARAM;
        // SAFETY: the UCM_LARGEDICT message carries only integers; no buffer
        // is involved, and `user_data` is the value the caller registered.
        unsafe { cb(UCM_LARGEDICT, self.user_data, dict_kb, limit_kb) == 1 }
    }

    fn notify_volumes(&mut self, upto: usize) {
        while self.notified < upto && self.notified + 1 < self.volume_paths.len() {
            self.notified += 1;
            let mut path = self.volume_paths[self.notified].clone();
            self.volume_callback(&mut path, RAR_VOL_NOTIFY);
        }
    }

    fn finish_loading(&mut self) {
        let mut volume_of = Vec::new();
        let mut physical = Vec::new();
        let mut service_flags = Vec::new();
        let mut flags = Vec::new();
        // rars keeps RAR 5 service blocks separate from file blocks. Listing
        // has to see both, in archive order, while extraction still sees files
        // only.
        for (v, a) in self.archives.iter().enumerate() {
            match a {
                Archive::Rar50Plus(x) => {
                    for block in &x.blocks {
                        let (file, service) = match block {
                            rars::rar50::Block::File(f) => (f, false),
                            rars::rar50::Block::Service(f) => (f, true),
                            _ => continue,
                        };
                        physical.push(rars::ArchiveMemberRef::Rar50Plus(file).to_owned());
                        service_flags.push(service);
                        flags.push(None);
                        volume_of.push(v);
                    }
                }
                Archive::Rar15To40(x) => {
                    for block in &x.blocks {
                        let rars::rar15_40::Block::File(file) = block else {
                            continue;
                        };
                        physical.push(rars::ArchiveMemberRef::Rar15To40(file).to_owned());
                        service_flags.push(false);
                        flags.push(Some(file.block.flags));
                        volume_of.push(v);
                    }
                }
                _ => {
                    for m in a.members() {
                        physical.push(m);
                        service_flags.push(false);
                        flags.push(None);
                        volume_of.push(v);
                    }
                }
            }
        }
        // Like libunrar, list one header per split file unless asked for every fragment.
        let keep: Vec<bool> = physical
            .iter()
            .enumerate()
            .map(|(i, m)| {
                self.open_mode == RAR_OM_LIST_INCSPLIT
                    || !m.meta.is_split_before
                    || (i == 0 && self.open_mode == RAR_OM_EXTRACT)
            })
            .collect();
        self.headers = physical
            .iter()
            .zip(&keep)
            .filter(|(_, k)| **k)
            .map(|(m, _)| m.clone())
            .collect();
        self.service = service_flags
            .iter()
            .zip(&keep)
            .filter(|(_, k)| **k)
            .map(|(s, _)| *s)
            .collect();
        self.header_volume = volume_of
            .iter()
            .zip(&keep)
            .filter(|(_, k)| **k)
            .map(|(v, _)| *v)
            .collect();
        let list = self.open_mode == RAR_OM_LIST;
        self.header_end_volume = (0..physical.len())
            .filter(|&i| keep[i])
            .map(|i| {
                let mut j = i;
                if self.open_mode != RAR_OM_LIST_INCSPLIT {
                    while physical[j].meta.is_split_after && j + 1 < physical.len() {
                        j += 1;
                        // Listing only steps into the volume after the first fragment.
                        if list {
                            break;
                        }
                    }
                }
                volume_of[j]
            })
            .collect();
        if !list {
            for i in 0..self.header_end_volume.len().saturating_sub(1) {
                self.header_end_volume[i] =
                    self.header_end_volume[i].max(self.header_volume[i + 1]);
            }
        }
        self.legacy_flags = flags
            .iter()
            .zip(&keep)
            .filter(|(_, k)| **k)
            .map(|(f, _)| *f)
            .collect();
        self.members = self.headers.clone();
        if self.open_mode == RAR_OM_EXTRACT && self.archives.len() > 1 {
            let files = rars::volume_members(&self.archives).unwrap_or_default();
            let file_count = self.service.iter().filter(|&&s| !s).count();
            if files.len() == file_count {
                let mut files = files.into_iter();
                for (member, &service) in self.members.iter_mut().zip(&self.service) {
                    if !service {
                        if let Some(next) = files.next() {
                            *member = next;
                        }
                    }
                }
            }
        }
        self.solid = self.archives.iter().any(archive_solid)
            || self
                .members
                .iter()
                .zip(&self.service)
                .any(|(m, &service)| !service && m.is_solid());
        let mut ord = 0;
        self.worker_index.clear();
        self.ordinal = self
            .members
            .iter()
            .enumerate()
            .map(|(i, m)| {
                if self.service[i] || m.meta.is_redirection || m.meta.is_split_before {
                    None
                } else {
                    self.worker_index.push(i);
                    ord += 1;
                    Some(ord - 1)
                }
            })
            .collect();
        self.volumes_loaded = true;
    }

    fn ensure_loaded(&mut self) -> Result<(), c_int> {
        if self.volumes_loaded {
            return Ok(());
        }
        // A missing volume only matters once a member continuing into it is
        // processed, so the members of the volumes found so far stay readable.
        match self.load_volumes() {
            Ok(()) => {}
            Err(ERAR_EOPEN) => self.volume_missing = true,
            Err(code) => return Err(code),
        }
        self.finish_loading();
        Ok(())
    }

    pub fn comment(&self) -> Result<Option<Vec<u8>>, c_int> {
        if self.archives.is_empty() {
            return Ok(None);
        }
        self.first_archive()
            .comment(self.password.as_deref())
            .map_err(|e| map_error(&e, false))
    }

    pub fn read_header(&mut self) -> Result<Header, c_int> {
        if self.runtime_exceeded {
            return Err(ERAR_USER_LIMIT);
        }
        if let Some(code) = self.poison {
            return Err(code);
        }
        if self.deferred_open {
            self.open_first(true)?;
        }
        self.ensure_loaded()?;
        let Some(_) = self.headers.get(self.cursor) else {
            return Err(if self.cut_tail {
                ERAR_BAD_DATA
            } else {
                ERAR_END_ARCHIVE
            });
        };
        self.notify_volumes(self.header_volume[self.cursor]);
        let m = &self.headers[self.cursor];
        let header = make_header(
            m,
            self.legacy_flags.get(self.cursor).copied().flatten(),
            self.service[self.cursor],
        );
        self.current = Some(self.cursor);
        self.cursor += 1;
        Ok(header)
    }

    fn workable(&self) -> bool {
        self.open_mode == RAR_OM_EXTRACT
    }

    pub fn process_file(
        &mut self,
        op: c_int,
        dest_path: Option<&[u8]>,
        dest_name: Option<&[u8]>,
    ) -> c_int {
        let idx = self.current;
        let written = self.disk_written;
        let code = self.process_inner(op, dest_path, dest_name);
        // As in libunrar, a data or password failure leaves the archive unreadable.
        match code {
            ERAR_BAD_DATA | ERAR_MISSING_PASSWORD => self.poison = Some(ERAR_BAD_DATA),
            ERAR_USER_LIMIT => {
                // The next header read resumes wherever the payload read stopped.
                let stored = idx.is_some_and(|i| self.members[i].meta.is_stored);
                let rar5 = matches!(self.first_archive(), Archive::Rar50Plus(_));
                let read_payload = self.disk_written > written || (rar5 && !stored);
                self.poison = Some(if !read_payload {
                    ERAR_BAD_DATA
                } else if self.cursor < self.headers.len() {
                    ERAR_USER_LIMIT
                } else {
                    ERAR_END_ARCHIVE
                });
            }
            ERAR_BAD_PASSWORD | ERAR_UNKNOWN => self.poison = Some(code),
            _ => {}
        }
        code
    }

    fn process_inner(
        &mut self,
        op: c_int,
        dest_path: Option<&[u8]>,
        dest_name: Option<&[u8]>,
    ) -> c_int {
        let Some(idx) = self.current.take() else {
            return ERAR_UNKNOWN;
        };
        if self.runtime_exceeded {
            return ERAR_USER_LIMIT;
        }
        if !(RAR_SKIP..=RAR_EXTRACT).contains(&op) {
            return ERAR_UNKNOWN;
        }
        if self.workable() && op != RAR_SKIP && self.members[idx].meta.is_split_before {
            return ERAR_BAD_DATA;
        }
        if self.volume_missing
            && idx + 1 == self.headers.len()
            && self.headers[idx].meta.is_split_after
        {
            return ERAR_EOPEN;
        }
        self.notify_volumes(self.header_end_volume[idx]);
        // Service blocks have no worker-side member; consuming their header is
        // enough, in both listing and extraction modes.
        if self.service[idx] || !self.workable() {
            return ERAR_SUCCESS;
        }
        let member = self.members[idx].clone();
        // RAR 5 dictionaries above libunrar's default 4 GiB ceiling need the
        // caller's UCM_LARGEDICT grant before the decoder may touch them.
        // A solid archive skips by decoding, so a skip of such a member needs
        // the same gate; a non-solid skip never touches the payload.
        if !member.meta.is_directory
            && dict_gate_wanted(op, self.solid, member_dict_bytes(&member))
            && !self.large_dict_allowed(&member)
        {
            return ERAR_LARGE_DICT;
        }
        let dest = if op == RAR_EXTRACT {
            match dest_name {
                Some(n) => path_of(n),
                None => {
                    let Ok(rel) = rars::entry_relative_path(&member.meta.name) else {
                        return ERAR_ECREATE;
                    };
                    path_of(dest_path.unwrap_or(b".")).join(rel)
                }
            }
        } else {
            PathBuf::new()
        };

        if member.meta.is_redirection {
            return if op == RAR_EXTRACT {
                make_redirect(&member, &dest)
            } else {
                ERAR_SUCCESS
            };
        }

        if op != RAR_SKIP && member.meta.is_encrypted && self.password.is_none() {
            self.ask_password();
            if self.password.is_none() {
                return ERAR_MISSING_PASSWORD;
            }
        }

        if member.meta.is_directory {
            if op == RAR_EXTRACT {
                if std::fs::create_dir_all(&dest).is_err() {
                    return ERAR_ECREATE;
                }
                apply_metadata(&dest, &member);
            }
            return match self.sync(idx, Cmd::Skip, None) {
                Ok(()) => ERAR_SUCCESS,
                Err(c) => c,
            };
        }
        if op == RAR_SKIP {
            return match self.sync(idx, Cmd::Skip, None) {
                Ok(()) => ERAR_SUCCESS,
                Err(c) => c,
            };
        }
        if is_legacy_unix_symlink(&member) {
            if op == RAR_EXTRACT {
                return self.extract_legacy_symlink(idx, &member, &dest);
            }
            if op == RAR_TEST {
                // libunrar consumes the stored target without invoking the
                // process-data callback for legacy link payloads.
                let mut sink = Sink {
                    file: None,
                    block: Vec::new(),
                    memory: None,
                    quiet: true,
                };
                return match self.sync(idx, Cmd::Extract, Some(&mut sink)) {
                    Ok(()) => ERAR_SUCCESS,
                    Err(c) => c,
                };
            }
        }

        let mut out = None;
        if op == RAR_EXTRACT {
            if let Some(parent) = dest.parent().filter(|p| !p.as_os_str().is_empty()) {
                if std::fs::create_dir_all(parent).is_err() {
                    return ERAR_ECREATE;
                }
            }
            match std::fs::File::create(&dest) {
                Ok(f) => {
                    // Stamp the Mark of the Web as the file is created, before
                    // anything is written to it: the file is never anywhere
                    // unmarked, even when a later member fails and the file is
                    // kept by KEEPBROKEN, and the stamp, itself a write to the
                    // file, lands before its time is restored.
                    if let Some(content) = self.motw.as_deref() {
                        crate::motw::stamp(&dest, content);
                    }
                    out = Some(BufWriter::with_capacity(1 << 16, f));
                }
                Err(_) => {
                    let _ = self.sync(idx, Cmd::Skip, None);
                    return ERAR_ECREATE;
                }
            }
        }
        let mut sink = Sink {
            file: out,
            block: Vec::new(),
            memory: None,
            quiet: false,
        };
        let result = self.sync(idx, Cmd::Extract, Some(&mut sink));
        let mut code = match result {
            Ok(()) => ERAR_SUCCESS,
            Err(c) => c,
        };
        if let Some(w) = sink.file.take() {
            match w.into_inner() {
                Ok(f) => {
                    drop(f);
                    if code == ERAR_SUCCESS {
                        apply_metadata(&dest, &member);
                    }
                }
                Err(_) if code == ERAR_SUCCESS => code = ERAR_EWRITE,
                Err(_) => {}
            }
            if code != ERAR_SUCCESS && self.op_flags & ROADOF_KEEPBROKEN == 0 {
                let _ = std::fs::remove_file(&dest);
            }
        }
        code
    }

    /// Legacy (RAR 1.5-4.x) Unix symlinks store the target as ordinary payload
    /// data. Collect it and create the link, matching libunrar's RAR_EXTRACT.
    fn extract_legacy_symlink(&mut self, idx: usize, member: &ArchiveMember, dest: &Path) -> c_int {
        let mut sink = Sink {
            file: None,
            block: Vec::new(),
            memory: Some(Vec::new()),
            quiet: true,
        };
        if let Err(c) = self.sync(idx, Cmd::Extract, Some(&mut sink)) {
            return c;
        }
        let target = sink.memory.take().unwrap_or_default();
        if target.is_empty() || target.contains(&0) {
            return ERAR_EREFERENCE;
        }
        let target = path_of(&target);
        let unsafe_target = target.is_absolute()
            || target
                .components()
                .any(|c| matches!(c, Component::ParentDir | Component::Prefix(_)));
        if unsafe_target {
            return ERAR_EREFERENCE;
        }
        if let Some(parent) = dest.parent().filter(|p| !p.as_os_str().is_empty()) {
            if std::fs::create_dir_all(parent).is_err() {
                return ERAR_ECREATE;
            }
        }
        let _ = std::fs::remove_file(dest);
        match symlink(&target, dest, member.meta.is_directory) {
            Ok(()) => ERAR_SUCCESS,
            Err(_) => ERAR_ECREATE,
        }
    }

    fn start_worker(&mut self) -> Result<(), c_int> {
        let stale = self
            .worker
            .as_ref()
            .is_some_and(|w| w.password != self.password);
        if stale {
            self.worker = None;
        }
        if self.worker.is_some() {
            return Ok(());
        }
        let (cmd_tx, cmd_rx) = channel();
        let (ack_tx, ack_rx) = channel();
        let (ev_tx, ev_rx) = channel();
        let archives = self.archives.clone();
        let password = self.password.clone();
        let solid = self.solid;
        let max_allocate = self.max_allocate;
        let max_runtime = self.max_runtime;
        let start_cpu = self.start_cpu;
        let join = std::thread::Builder::new()
            .name("unrars-worker".into())
            .stack_size(16 << 20)
            .spawn(move || {
                worker_main(
                    archives,
                    password,
                    solid,
                    max_allocate,
                    max_runtime,
                    start_cpu,
                    ev_tx,
                    cmd_rx,
                    ack_rx,
                )
            })
            .map_err(|_| ERAR_NO_MEMORY)?;
        self.worker = Some(Worker {
            cmd_tx,
            ack_tx,
            ev_rx,
            join: Some(join),
            password: self.password.clone(),
            consumed: 0,
            pending: None,
            finished: false,
        });
        Ok(())
    }

    fn skip_is_real(&self, idx: usize) -> bool {
        self.archives.len() == 1 && (self.members[idx].meta.is_directory || !self.solid)
    }

    /// The worker thread started by `start_worker`, surfaced as an error rather
    /// than a panic if that guarantee is ever broken.
    fn worker_mut(&mut self) -> Result<&mut Worker, c_int> {
        self.worker.as_mut().ok_or(ERAR_UNKNOWN)
    }

    /// How many members the worker has consumed, as an error if the worker is
    /// unexpectedly absent.
    fn worker_consumed(&self) -> Result<usize, c_int> {
        self.worker.as_ref().map(|w| w.consumed).ok_or(ERAR_UNKNOWN)
    }

    /// Brings the worker to `idx` (skipping earlier members) and applies `cmd` there.
    fn sync(&mut self, idx: usize, cmd: Cmd, sink: Option<&mut Sink>) -> Result<(), c_int> {
        let Some(ord) = self.ordinal[idx] else {
            // Service, redirect and split-fragment members have no worker-side
            // counterpart, so there is nothing to synchronise.
            return Ok(());
        };
        if cmd == Cmd::Skip && self.skip_is_real(idx) && self.worker.is_none() {
            return Ok(());
        }
        self.start_worker()?;
        while self.worker_consumed()? < ord {
            let consumed = self.worker_consumed()?;
            let j = *self.worker_index.get(consumed).ok_or(ERAR_UNKNOWN)?;
            self.step(j, Cmd::Skip, None)?;
        }
        if self.worker_consumed()? > ord {
            return Ok(());
        }
        self.step(idx, cmd, sink)
    }

    fn step(&mut self, idx: usize, cmd: Cmd, mut sink: Option<&mut Sink>) -> Result<(), c_int> {
        let real_skip = self.skip_is_real(idx);
        let w = self.worker_mut()?;
        let first = match w.pending.take() {
            Some(e) => e,
            None if w.finished => Event::Done(Ok(())),
            None => w
                .ev_rx
                .recv()
                .unwrap_or(Event::Done(Err(rars::Error::Cancelled))),
        };
        match first {
            Event::Member => {}
            Event::Done(r) => {
                w.finished = true;
                return Err(match r {
                    Err(e) => self.limit_code(&e),
                    Ok(()) => ERAR_BAD_DATA,
                });
            }
            Event::Failed(e) => return Err(self.limit_code(&e)),
            // The worker always announces a member before streaming its
            // chunks, so a chunk cannot arrive as the first event.
            Event::Chunk(_) => return Err(ERAR_UNKNOWN),
        }
        if w.cmd_tx.send(cmd).is_err() {
            return Err(ERAR_UNKNOWN);
        }
        w.consumed += 1;
        if cmd == Cmd::Skip && real_skip {
            return Ok(());
        }
        self.abort_code = None;
        loop {
            let w = self.worker_mut()?;
            let ev = w
                .ev_rx
                .recv()
                .unwrap_or(Event::Done(Err(rars::Error::Cancelled)));
            match ev {
                Event::Chunk(data) => {
                    let mut ok = true;
                    match sink.as_deref_mut() {
                        // Disk-limited extraction buffers and admits in blocks.
                        Some(s) if self.max_disk_write > 0 && s.file.is_some() => {
                            s.block.extend_from_slice(&data);
                            while ok && s.block.len() >= DISK_BLOCK {
                                let block: Vec<u8> = s.block.drain(..DISK_BLOCK).collect();
                                ok = self.admit_block(s, &block);
                            }
                        }
                        Some(s) => {
                            if let Some(f) = s.file.as_mut() {
                                if f.write_all(&data).is_err() {
                                    self.abort_code = Some(ERAR_EWRITE);
                                    ok = false;
                                }
                            }
                            if let Some(m) = s.memory.as_mut() {
                                m.extend_from_slice(&data);
                            }
                            if ok && !s.quiet && !self.report_data(&data) {
                                self.abort_code = Some(ERAR_UNKNOWN);
                                ok = false;
                            }
                        }
                        // Solid archives stream chunks even while skipping, with
                        // no sink; report them all the same as above.
                        None => {
                            if !self.report_data(&data) {
                                self.abort_code = Some(ERAR_UNKNOWN);
                                ok = false;
                            }
                        }
                    }
                    let _ = self.worker_mut()?.ack_tx.send(ok);
                }
                Event::Member => {
                    self.worker_mut()?.pending = Some(Event::Member);
                    return self.flush_block(sink);
                }
                Event::Failed(e) => {
                    let code = self.abort_code.unwrap_or_else(|| self.limit_code(&e));
                    return Err(code);
                }
                Event::Done(r) => {
                    let w = self.worker_mut()?;
                    w.finished = true;
                    let code = match r {
                        Err(e) => self.abort_code.unwrap_or_else(|| self.limit_code(&e)),
                        Ok(()) => return self.flush_block(sink),
                    };
                    return Err(code);
                }
            }
        }
    }

    /// Writes one block to disk unless that would exceed the disk limit.
    fn admit_block(&mut self, s: &mut Sink, block: &[u8]) -> bool {
        if self.disk_written + block.len() as u64 > self.max_disk_write {
            self.abort_code = Some(ERAR_USER_LIMIT);
            return false;
        }
        if let Some(f) = s.file.as_mut() {
            if f.write_all(block).is_err() {
                self.abort_code = Some(ERAR_EWRITE);
                return false;
            }
        }
        if let Some(m) = s.memory.as_mut() {
            m.extend_from_slice(block);
        }
        self.disk_written += block.len() as u64;
        if !s.quiet && !self.report_data(block) {
            self.abort_code = Some(ERAR_UNKNOWN);
            return false;
        }
        true
    }

    fn flush_block(&mut self, sink: Option<&mut Sink>) -> Result<(), c_int> {
        let Some(s) = sink.filter(|s| !s.block.is_empty()) else {
            return Ok(());
        };
        let block = std::mem::take(&mut s.block);
        if self.admit_block(s, &block) {
            Ok(())
        } else {
            Err(self.abort_code.unwrap_or(ERAR_UNKNOWN))
        }
    }

    fn report_data(&self, data: &[u8]) -> bool {
        if let Some(cb) = self.callback {
            // SAFETY: `data` is a live `&[u8]`; its pointer and length are
            // valid for the duration of the callback.
            (unsafe {
                cb(
                    UCM_PROCESSDATA,
                    self.user_data,
                    data.as_ptr() as LPARAM,
                    data.len() as LPARAM,
                )
            }) != -1
        } else if let Some(p) = self.process_data {
            // SAFETY: `data` is a live `&[u8]`; its pointer is valid for the
            // duration of the callback.
            (unsafe { p(data.as_ptr() as *mut u8, data.len() as c_int) }) != 0
        } else {
            true
        }
    }
}

struct Sink {
    file: Option<BufWriter<std::fs::File>>,
    block: Vec<u8>,
    /// Optional in-memory target, used to read legacy Unix symlink payloads.
    memory: Option<Vec<u8>>,
    /// Suppress process-data callbacks (libunrar does this for link payloads).
    quiet: bool,
}

// Writes are admitted against the disk limit in blocks of this size.
const DISK_BLOCK: usize = 4 << 20;

fn apply_metadata(path: &Path, m: &ArchiveMember) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if m.meta.attr_source() == rars::AttrSource::Unix {
            let mode = (m.meta.file_attr & 0o7777) as u32;
            if mode != 0 {
                let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode));
            }
        }
    }
    if let Some(t) = m.meta.modification_time() {
        if let Ok(t) = std::time::SystemTime::try_from(t) {
            if let Ok(f) = std::fs::File::open(path) {
                let _ = f.set_modified(t);
            }
        }
    }
}

#[cfg(unix)]
fn symlink(target: &Path, dest: &Path, _dir: bool) -> std::io::Result<()> {
    std::os::unix::fs::symlink(target, dest)
}

#[cfg(windows)]
fn symlink(target: &Path, dest: &Path, dir: bool) -> std::io::Result<()> {
    if dir {
        std::os::windows::fs::symlink_dir(target, dest)
    } else {
        std::os::windows::fs::symlink_file(target, dest)
    }
}

fn make_redirect(m: &ArchiveMember, dest: &Path) -> c_int {
    let ArchiveMemberDetail::Rar50Plus {
        redirection: Some(r),
        ..
    } = &m.detail
    else {
        return ERAR_SUCCESS;
    };
    if r.redirection_type != 1 && r.redirection_type != 2 {
        return ERAR_SUCCESS;
    }
    let target = path_of(&r.target_name);
    let unsafe_target = target.is_absolute()
        || target
            .components()
            .any(|c| matches!(c, Component::ParentDir | Component::Prefix(_)));
    if unsafe_target {
        return ERAR_EREFERENCE;
    }
    if let Some(parent) = dest.parent().filter(|p| !p.as_os_str().is_empty()) {
        if std::fs::create_dir_all(parent).is_err() {
            return ERAR_ECREATE;
        }
    }
    let _ = std::fs::remove_file(dest);
    match symlink(&target, dest, m.meta.is_directory) {
        Ok(()) => ERAR_SUCCESS,
        Err(_) => ERAR_ECREATE,
    }
}

/// libunrar 7.x refuses RAR 5 dictionaries above this ceiling unless the
/// `UCM_LARGEDICT` callback grants them. RAROpenArchiveDataEx has no
/// `MaxDictSize` field to raise the limit, so it stays at the 4 GiB default.
const DEFAULT_DICT_LIMIT_BYTES: u64 = 4 * 1024 * 1024 * 1024;

/// A RAR 5 member's declared dictionary size, in KiB (the value libunrar
/// reports in `DictSize`). Mirrors rars' decoding of the compression-info
/// field: v0 dictionaries are `128 KiB << power` (power capped at 15), while
/// RAR 7 (v1) dictionaries are `(fraction + 32) << (power + 12)` bytes.
fn dict_kb(compression_info: u64) -> u64 {
    let version = (compression_info & 0x3f) as u8;
    let power = ((compression_info >> 10) & 0x1f) as u8;
    let fraction = ((compression_info >> 15) & 0x1f) as u8;
    if version == 0 {
        128_u64 << power
    } else {
        // (fraction + 32) << (power + 12) bytes, in KiB.
        u64::from(fraction + 32) << (u32::from(power) + 2)
    }
}

/// A RAR 5 member's declared dictionary size in bytes.
fn member_dict_bytes(m: &ArchiveMember) -> u64 {
    let ArchiveMemberDetail::Rar50Plus {
        compression_info, ..
    } = &m.detail
    else {
        return 0;
    };
    dict_kb(*compression_info).saturating_mul(1024)
}

/// Whether the operation will decode `op` on a member: extracting and testing
/// always do, and only a solid archive decodes a skipped member.
fn decodes_member(op: c_int, solid: bool) -> bool {
    match op {
        RAR_EXTRACT | RAR_TEST => true,
        RAR_SKIP if solid => true,
        _ => false,
    }
}

/// Whether `op` on a solid/non-solid archive would need the `UCM_LARGEDICT`
/// grant for a member whose declared dictionary is `dict_bytes`.
fn dict_gate_wanted(op: c_int, solid: bool, dict_bytes: u64) -> bool {
    decodes_member(op, solid) && dict_bytes > DEFAULT_DICT_LIMIT_BYTES
}

/// The `ERAR_USER_LIMIT` code for an exceeded caller budget, when the error
/// matches one: a `MaxRuntime` CPU budget shows up as rars' cancellations, and
/// a `MaxAllocate` workspace budget as its memory error. `None` means the
/// error describes something else.
fn budget_error(e: &rars::Error, max_runtime: u64, max_allocate: u64) -> Option<c_int> {
    if max_runtime > 0 && e.kind() == rars::ErrorKind::Cancelled {
        return Some(ERAR_USER_LIMIT);
    }
    if max_allocate > 0 && matches!(e, rars::Error::MemoryLimitExceeded { .. }) {
        return Some(ERAR_USER_LIMIT);
    }
    None
}

fn make_header(m: &ArchiveMember, legacy_flags: Option<u16>, service: bool) -> Header {
    let meta = &m.meta;
    let mut flags = if service { RHDF_SERVICE } else { 0 };
    if !service {
        if meta.is_split_before {
            flags |= RHDF_SPLITBEFORE;
        }
        if meta.is_split_after {
            flags |= RHDF_SPLITAFTER;
        }
        if m.is_solid() {
            flags |= RHDF_SOLID;
        }
        if meta.is_directory {
            flags |= RHDF_DIRECTORY;
        }
    }
    if meta.is_encrypted {
        flags |= RHDF_ENCRYPTED;
    }
    let mut name = meta.name.clone();
    if meta.family != ArchiveFamily::Rar50Plus {
        for b in name.iter_mut().filter(|b| **b == b'\\') {
            *b = b'/';
        }
    }
    let mut h = Header {
        name,
        flags,
        pack_size: meta.packed_size,
        unp_size: meta.unpacked_size,
        host_os: 0,
        crc: 0,
        file_time: 0,
        unp_ver: 0,
        method: 0,
        attr: meta.file_attr as u32,
        dict_kb: 0,
        hash_type: RAR_HASH_NONE,
        hash: [0; 32],
        redir_type: 0,
        redir_name: Vec::new(),
        dir_target: 0,
        mtime: 0,
        ctime: 0,
        atime: 0,
    };
    // libunrar reports RAR 1.5-4.x Unix symlinks as redirections of type 1
    // without a redir_name; the target lives in the member payload.
    if is_legacy_unix_symlink(m) {
        h.redir_type = 1;
    }
    match &m.detail {
        ArchiveMemberDetail::Rar13 {
            method,
            unpack_version,
            file_checksum,
            ..
        } => {
            let _ = unpack_version;
            h.host_os = 2;
            h.method = 0x30 + u32::from(*method);
            h.unp_ver = 13;
            h.dict_kb = 64;
            h.crc = u32::from(*file_checksum);
            h.hash_type = RAR_HASH_CRC32;
            h.hash[..4].copy_from_slice(&h.crc.to_le_bytes());
            h.file_time = match meta.stored_modification_time() {
                Some(StoredTimestamp::DosLocal(raw)) => raw,
                _ => 0,
            };
        }
        ArchiveMemberDetail::Rar15To40 {
            method,
            unpack_version,
            crc32,
            ..
        } => {
            h.host_os = match meta.host_os.unwrap_or(0) {
                0 => 2,
                n => n as u32,
            };
            h.method = u32::from(*method);
            h.unp_ver = u32::from(*unpack_version);
            h.crc = *crc32;
            h.hash_type = RAR_HASH_CRC32;
            h.hash[..4].copy_from_slice(&crc32.to_le_bytes());
            h.file_time = match meta.stored_modification_time() {
                Some(StoredTimestamp::DosLocal(raw)) => raw,
                _ => 0,
            };
            if let Some(f) = legacy_flags.map(|f| (f >> 5) & 7).filter(|&w| w != 7) {
                h.dict_kb = 64 << f;
            }
        }
        ArchiveMemberDetail::Rar50Plus {
            compression_info: ci,
            crc32,
            redirection,
            hash,
            ..
        } => {
            h.host_os = match meta.host_os {
                Some(0) => 2,
                Some(1) => 3,
                _ => 3,
            };
            h.method = 0x30 + ((*ci >> 7) & 7) as u32;
            h.unp_ver = match ci & 0x3f {
                0 => 50,
                v => 50 + 20 * v as u32,
            };
            if !meta.is_directory {
                h.dict_kb = dict_kb(*ci) as u32;
            }
            h.crc = crc32.unwrap_or(0);
            match hash {
                Some(ArchiveMemberHash::Blake2sp(d)) => {
                    h.hash_type = RAR_HASH_BLAKE2;
                    h.hash = *d;
                    h.crc = u32::from_le_bytes([d[0], d[1], d[2], d[3]]);
                }
                _ => {
                    if let Some(c) = crc32 {
                        h.hash_type = RAR_HASH_CRC32;
                        h.hash[..4].copy_from_slice(&c.to_le_bytes());
                    }
                }
            }
            if !service {
                h.file_time = match meta.stored_modification_time() {
                    Some(StoredTimestamp::UnixSeconds(secs)) => dos_from_unix(i64::from(secs)),
                    _ => 0,
                };
            }
            if let Some(r) = redirection {
                h.redir_type = r.redirection_type as u32;
                h.redir_name = r.target_name.clone();
                h.dir_target = (r.flags & 1) as u32;
            }
            if !service {
                if let Ok(times) = m.times() {
                    let ft = |x: Option<Timestamp>| {
                        x.map_or(0, |x| filetime_from_unix_nanos(x.unix_nanoseconds()))
                    };
                    h.ctime = ft(times.created);
                    h.atime = ft(times.accessed);
                }
            }
        }
        _ => {}
    }
    if !service {
        if let Some(t) = meta.modification_time() {
            h.mtime = filetime_from_unix_nanos(t.unix_nanoseconds());
        }
    }
    h
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Encodes a RAR 5 compression-info field for the given algorithm version,
    /// dictionary power and (v1) fraction.
    fn comp_info(version: u8, power: u8, fraction: u8) -> u64 {
        u64::from(version) | (u64::from(power) << 10) | (u64::from(fraction) << 15)
    }

    /// rars' own dictionary-size decoding for v0/v1, in KiB.
    fn rars_dict_kb(version: u8, power: u8, fraction: u8) -> u64 {
        if version == 0 {
            ((128 * 1024_u64) << power) / 1024
        } else {
            ((u64::from(fraction) + 32) << (u32::from(power) + 12)) / 1024
        }
    }

    #[test]
    fn dict_kb_matches_rars() {
        for &(v, p, f) in &[
            (0, 0u8, 0u8),
            (0, 4, 0),
            (1, 0, 0),
            (1, 1, 1),
            (1, 8, 5),
            (1, 15, 0),
            (1, 20, 0),
            (1, 31, 31),
        ] {
            let got = dict_kb(comp_info(v, p, f));
            let want = rars_dict_kb(v, p, f);
            assert_eq!(got, want, "ci v{v} p{p} f{f}");
        }
        // The default 4 GiB ceiling in KiB, and a 128 GiB declared dictionary.
        assert_eq!(DEFAULT_DICT_LIMIT_BYTES / 1024, 4 * 1024 * 1024);
        assert!(dict_kb(comp_info(1, 20, 0)) * 1024 > DEFAULT_DICT_LIMIT_BYTES);
    }

    #[test]
    fn dict_gate_fires_only_when_decoding_over_the_limit() {
        const BIG: u64 = DEFAULT_DICT_LIMIT_BYTES + 1;
        const OK: u64 = DEFAULT_DICT_LIMIT_BYTES;
        // Extracting and testing decode; solid skips decode; listing skips do not.
        assert!(dict_gate_wanted(RAR_EXTRACT, false, BIG));
        assert!(dict_gate_wanted(RAR_TEST, false, BIG));
        assert!(dict_gate_wanted(RAR_SKIP, true, BIG));
        assert!(!dict_gate_wanted(RAR_SKIP, false, BIG));
        // Exactly at the ceiling is allowed without a prompt.
        assert!(!dict_gate_wanted(RAR_EXTRACT, false, OK));
        assert!(!dict_gate_wanted(RAR_EXTRACT, false, OK - 1));
    }

    #[test]
    fn budget_errors_map_to_user_limit() {
        // A cancelled extraction is a MaxRuntime budget hit, and only then.
        let mut b = rars::Builder::new(rars::ArchiveVersion::Rar50);
        b.add_bytes(b"f".to_vec(), b"x".to_vec(), None, None)
            .unwrap();
        let bytes = b.to_bytes().unwrap();
        let archive = rars::ArchiveReader::read_owned(bytes).unwrap();
        let token = rars::ReadCancellation::new();
        token.cancel();
        let err = archive
            .extract_to_with_options(
                rars::ArchiveReadOptions::new().with_cancellation(&token),
                |_| Ok(Box::new(std::io::sink())),
            )
            .unwrap_err();
        assert_eq!(err.kind(), rars::ErrorKind::Cancelled);
        assert_eq!(budget_error(&err, 1, 0), Some(crate::abi::ERAR_USER_LIMIT));
        assert_eq!(budget_error(&err, 0, 0), None);
        // Without a MaxRuntime budget a cancellation is an ordinary error.
        assert_eq!(budget_error(&err, 0, 1), None);
    }
}
