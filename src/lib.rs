//! libunrar-compatible C ABI implemented on top of the `rars` crate.
//!
//! # Safety
//! Every `unsafe fn` here is an FFI boundary exposed to C, or a helper only
//! reachable from one. Each carries a `# Safety` contract describing the
//! validity of the raw pointers it touches.

pub mod abi;
mod motw;
mod session;
mod util;

use abi::*;
use session::{Handle, Header};
use std::os::raw::{c_char, c_int, c_void};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::ptr::{addr_of, addr_of_mut};
use util::{wide_decode, wide_encode};

fn guard<T>(default: T, f: impl FnOnce() -> T) -> T {
    catch_unwind(AssertUnwindSafe(f)).unwrap_or(default)
}

/// Reads a NUL-terminated byte string without copying.
///
/// # Safety
/// `p` must be null, or point to an array of `c_char`s that is readable and
/// terminated by a zero byte within a bounded distance of `p`.
unsafe fn cstr_bytes<'a>(p: *const c_char) -> Option<&'a [u8]> {
    (!p.is_null()).then(|| std::ffi::CStr::from_ptr(p).to_bytes())
}

/// Reads a NUL-terminated wide string and converts it to UTF-8.
///
/// # Safety
/// `p` must be null, or point to an array of `wchar`s that is readable and
/// terminated by a zero unit within a bounded distance of `p`.
unsafe fn wide_to_utf8(p: *const wchar) -> Option<Vec<u8>> {
    if p.is_null() {
        return None;
    }
    let mut units = Vec::new();
    let mut i = 0;
    loop {
        // SAFETY: `p` is readable through its terminator (see the contract).
        let c = unsafe { p.add(i).read() };
        if c == 0 {
            break;
        }
        units.push(c);
        i += 1;
    }
    Some(wide_decode(&units).into_bytes())
}

/// Writes a NUL-terminated byte string into `dst`, truncating to `cap` bytes
/// at a UTF-8 character boundary.
///
/// # Safety
/// `dst` must point to a writable buffer of at least `cap` bytes and `cap`
/// must be non-zero.
unsafe fn put_narrow(dst: *mut c_char, cap: usize, src: &[u8]) {
    let mut n = src.len().min(cap - 1);
    if let Ok(s) = std::str::from_utf8(src) {
        while n > 0 && !s.is_char_boundary(n) {
            n -= 1;
        }
    }
    // SAFETY: `dst` has `cap` writable bytes and `n < cap`, so both the copy
    // and the terminator write land inside it.
    std::ptr::copy_nonoverlapping(src.as_ptr() as *const c_char, dst, n);
    dst.add(n).write(0);
}

/// Writes a NUL-terminated wide string into `dst`, truncating at `cap` units.
///
/// # Safety
/// `dst` must point to a writable buffer of at least `cap` units and `cap`
/// must be non-zero.
unsafe fn put_wide(dst: *mut wchar, cap: usize, src: &[u8]) {
    let mut n = 0;
    for ch in String::from_utf8_lossy(src).chars() {
        let mut buf = [0 as wchar; 2];
        let units = wide_encode(ch, &mut buf);
        if n + units.len() >= cap {
            break;
        }
        // SAFETY: `dst` has `cap` writable units and each write is at `n < cap`.
        for &u in units.iter() {
            dst.add(n).write(u);
            n += 1;
        }
    }
    dst.add(n).write(0);
}

/// Most wide units a `RAROpenArchiveDataEx.MarkOfTheWeb` output buffer can
/// hold. The field carries no size, so the caller must allocate at least this
/// many; the archive's mark, the security zone alone, is far shorter.
const MARK_OF_THE_WEB_CAP: usize = 512;

/// Writes the archive's Mark of the Web into the caller's `MarkOfTheWeb`
/// buffer as a NUL-terminated wide string, truncated at `cap` units; a buffer
/// for an unmarked archive gets an empty string.
///
/// # Safety
/// `buf` must point to a writable buffer of at least `cap` wide units and
/// `cap` must be non-zero.
unsafe fn put_mark(buf: *mut wchar, cap: usize, content: Option<&[u8]>) {
    match content {
        Some(content) => put_wide(buf, cap, content),
        None => buf.write(0),
    }
}

// RAR 3.x stores Unicode comments as UTF-16LE without a marker, so detect
// them by the high bytes being mostly zero and normalise to UTF-8.
fn comment_utf8(c: Vec<u8>) -> Vec<u8> {
    let c = c
        .strip_prefix(&[0xff, 0xfe][..])
        .map(<[u8]>::to_vec)
        .unwrap_or(c);
    if c.len() < 2 || !c.len().is_multiple_of(2) {
        return c;
    }
    let zeros = c.chunks_exact(2).filter(|p| p[1] == 0).count();
    if zeros * 4 < (c.len() / 2) * 3 {
        return c;
    }
    let units: Vec<u16> = c
        .chunks_exact(2)
        .map(|p| u16::from_le_bytes([p[0], p[1]]))
        .collect();
    String::from_utf16_lossy(&units).into_bytes()
}

/// Fills the caller's narrow comment buffer and reports how much was written.
///
/// # Safety
/// `buf` must be null or a writable buffer of `size` bytes; `out_size` and
/// `out_state` must be writable `u32` locations.
unsafe fn fill_comment(
    h: &Handle,
    buf: *mut c_char,
    size: u32,
    out_size: *mut u32,
    out_state: *mut u32,
) {
    // SAFETY: `out_size`/`out_state` are writable per the contract; `buf` is
    // only touched when non-null with a positive `size`.
    out_size.write_unaligned(0);
    out_state.write_unaligned(0);
    if buf.is_null() || size == 0 {
        return;
    }
    match h.comment().map(|c| c.map(comment_utf8)) {
        Ok(Some(c)) => {
            let n = c.len().min(size as usize - 1);
            // SAFETY: `buf` has `size` bytes, `n < size`, so the copy and the
            // terminator write stay in bounds; see the function contract.
            std::ptr::copy_nonoverlapping(c.as_ptr() as *const c_char, buf, n);
            buf.add(n).write(0);
            // SAFETY: `out_size`/`out_state` are writable per the contract.
            out_size.write_unaligned(n as u32 + 1);
            out_state.write_unaligned(if n < c.len() {
                ERAR_SMALL_BUF as u32
            } else {
                1
            });
        }
        Ok(None) => {}
        Err(code) => out_state.write_unaligned(code as u32),
    }
}

/// Fills the caller's wide comment buffer and reports how much was written.
///
/// # Safety
/// `buf` must be null or a writable buffer of `size` wide units; `out_size`
/// and `out_state` must be writable `u32` locations.
unsafe fn fill_comment_wide(
    h: &Handle,
    buf: *mut wchar,
    size: u32,
    out_size: *mut u32,
    out_state: *mut u32,
) {
    // SAFETY: `out_size`/`out_state` are writable per the contract.
    out_size.write_unaligned(0);
    out_state.write_unaligned(0);
    if buf.is_null() || size == 0 {
        return;
    }
    match h.comment().map(|c| c.map(comment_utf8)) {
        Ok(Some(c)) => {
            // SAFETY: `buf` is a writable buffer of `size (>= 1)` units.
            put_wide(buf, size as usize, &c);
            let mut n = 0;
            // SAFETY: `put_wide` wrote a terminator at `n < size`.
            while unsafe { buf.add(n).read() } != 0 {
                n += 1;
            }
            let full: usize = String::from_utf8_lossy(&c)
                .chars()
                .map(|ch| wide_encode(ch, &mut [0 as wchar; 2]).len())
                .sum();
            // SAFETY: `out_size`/`out_state` are writable per the contract.
            out_size.write_unaligned(n as u32 + 1);
            out_state.write_unaligned(if n < full { ERAR_SMALL_BUF as u32 } else { 1 });
        }
        Ok(None) => {}
        Err(code) => out_state.write_unaligned(code as u32),
    }
}

fn do_open(
    name: Vec<u8>,
    mode: u32,
    callback: UNRARCALLBACK,
    user: LPARAM,
    op_flags: u32,
) -> Result<Box<Handle>, c_int> {
    Handle::open(name, mode, callback, user, op_flags, None).map(Box::new)
}

/// Opens an archive (classic narrow-name entry point).
///
/// # Safety
/// `d` must be a valid, writable pointer to a `RAROpenArchiveData` whose
/// `ArcName` is a null or NUL-terminated C string, and whose comment fields
/// describe a valid writable buffer when `CmtBufSize` is non-zero.
#[no_mangle]
pub unsafe extern "system" fn RAROpenArchive(d: *mut RAROpenArchiveData) -> *mut c_void {
    guard(std::ptr::null_mut(), || {
        if d.is_null() {
            return std::ptr::null_mut();
        }
        let Some(name) = cstr_bytes((*d).ArcName) else {
            addr_of_mut!((*d).OpenResult).write_unaligned(ERAR_EOPEN as u32);
            return std::ptr::null_mut();
        };
        match do_open(name.to_vec(), (*d).OpenMode, None, 0, 0) {
            Ok(h) => {
                addr_of_mut!((*d).OpenResult).write_unaligned(0);
                fill_comment(
                    &h,
                    (*d).CmtBuf,
                    (*d).CmtBufSize,
                    addr_of_mut!((*d).CmtSize),
                    addr_of_mut!((*d).CmtState),
                );
                Box::into_raw(h) as *mut c_void
            }
            Err(code) => {
                addr_of_mut!((*d).OpenResult).write_unaligned(code as u32);
                std::ptr::null_mut()
            }
        }
    })
}

/// Opens an archive, preferring the wide name and reading callback setup.
///
/// # Safety
/// `d` must be a valid, writable pointer to a `RAROpenArchiveDataEx`; its
/// `ArcName`/`ArcNameW` must be null or NUL-terminated, its `Callback` a valid
/// closure for the call whenever present, and its comment fields a valid
/// writable buffer when a positive size is given.
#[no_mangle]
pub unsafe extern "system" fn RAROpenArchiveEx(d: *mut RAROpenArchiveDataEx) -> *mut c_void {
    guard(std::ptr::null_mut(), || {
        if d.is_null() {
            return std::ptr::null_mut();
        }
        let name = cstr_bytes((*d).ArcName)
            .map(<[u8]>::to_vec)
            .or_else(|| wide_to_utf8((*d).ArcNameW));
        let Some(name) = name else {
            addr_of_mut!((*d).OpenResult).write_unaligned(ERAR_EOPEN as u32);
            return std::ptr::null_mut();
        };
        let callback = addr_of!((*d).Callback).read_unaligned();
        let user = addr_of!((*d).UserData).read_unaligned();
        // MaxAllocate is in MB and MaxRuntime in seconds;
        // the runtime clock starts when the archive is opened, before parsing.
        let max_allocate = u64::from(addr_of!((*d).MaxAllocate).read_unaligned()) << 20;
        let max_runtime = u64::from(addr_of!((*d).MaxRuntime).read_unaligned());
        let start_cpu = crate::util::cpu_seconds_if(max_runtime);
        match do_open(name, (*d).OpenMode, callback, user, (*d).OpFlags) {
            Ok(mut h) => {
                h.max_disk_write = u64::from(addr_of!((*d).MaxDiskWrite).read_unaligned()) << 20;
                h.max_allocate = max_allocate;
                h.max_runtime = max_runtime;
                h.start_cpu = start_cpu;
                addr_of_mut!((*d).OpenResult).write_unaligned(0);
                addr_of_mut!((*d).Flags).write_unaligned(h.open_flags());
                // The archive's Mark of the Web, when the caller wants it: the
                // buffer holds the security zone alone, or an empty string.
                let mark = addr_of!((*d).MarkOfTheWeb).read_unaligned();
                if !mark.is_null() {
                    // SAFETY: the caller's `MarkOfTheWeb` buffer is agreed to
                    // hold `MARK_OF_THE_WEB_CAP` wide units (see the constant).
                    put_mark(mark, MARK_OF_THE_WEB_CAP, h.motw.as_deref());
                }
                if !(*d).CmtBufW.is_null() && (*d).CmtBufSize > 0 {
                    fill_comment_wide(
                        &h,
                        (*d).CmtBufW,
                        (*d).CmtBufSize,
                        addr_of_mut!((*d).CmtSize),
                        addr_of_mut!((*d).CmtState),
                    );
                } else {
                    fill_comment(
                        &h,
                        (*d).CmtBuf,
                        (*d).CmtBufSize,
                        addr_of_mut!((*d).CmtSize),
                        addr_of_mut!((*d).CmtState),
                    );
                }
                Box::into_raw(h) as *mut c_void
            }
            Err(code) => {
                addr_of_mut!((*d).OpenResult).write_unaligned(code as u32);
                std::ptr::null_mut()
            }
        }
    })
}

/// Closes an archive returned by a `RAROpen*` function and frees it.
///
/// # Safety
/// `handle` must be null or a pointer previously returned by `RAROpenArchive`
/// or `RAROpenArchiveEx` that has not already been passed here.
#[no_mangle]
pub unsafe extern "system" fn RARCloseArchive(handle: *mut c_void) -> c_int {
    guard(ERAR_UNKNOWN, || {
        if handle.is_null() {
            return ERAR_ECLOSE;
        }
        // SAFETY: `handle` is a `Box` leak from `RAROpen*` taken exactly once;
        // callers must not use it again (see function contract).
        drop(unsafe { Box::from_raw(handle as *mut Handle) });
        ERAR_SUCCESS
    })
}

macro_rules! common_header_fields {
    ($d:expr, $h:expr) => {{
        addr_of_mut!((*$d).Flags).write_unaligned($h.flags);
        addr_of_mut!((*$d).PackSize).write_unaligned($h.pack_size as u32);
        addr_of_mut!((*$d).UnpSize).write_unaligned($h.unp_size as u32);
        addr_of_mut!((*$d).HostOS).write_unaligned($h.host_os);
        addr_of_mut!((*$d).FileCRC).write_unaligned($h.crc);
        addr_of_mut!((*$d).FileTime).write_unaligned($h.file_time);
        addr_of_mut!((*$d).UnpVer).write_unaligned($h.unp_ver);
        addr_of_mut!((*$d).Method).write_unaligned($h.method);
        addr_of_mut!((*$d).FileAttr).write_unaligned($h.attr);
        addr_of_mut!((*$d).CmtSize).write_unaligned(0);
        addr_of_mut!((*$d).CmtState).write_unaligned(0);
    }};
}

/// Fills a classic `RARHeaderData` the way libunrar's `RARReadHeader` does.
///
/// # Safety
/// `d` must point to a valid, writable `RARHeaderData` of the expected size;
/// `arc` and `h` are ordinary `&[u8]`/`&Header` values.
unsafe fn fill_header(d: *mut RARHeaderData, arc: &[u8], h: &Header) {
    put_narrow(addr_of_mut!((*d).ArcName) as *mut c_char, 260, arc);
    put_narrow(addr_of_mut!((*d).FileName) as *mut c_char, 260, &h.name);
    common_header_fields!(d, h);
}

/// Fills an extended `RARHeaderDataEx`, mirroring `RARReadHeaderEx`.
///
/// # Safety
/// `d` must point to a valid, writable `RARHeaderDataEx` of the expected
/// size; its `RedirName`/`ArcNameEx`/`FileNameEx` secondary buffers, when
/// non-null, must be writable for the sizes given alongside them.
unsafe fn fill_header_ex(d: *mut RARHeaderDataEx, arc: &[u8], h: &Header) {
    put_narrow(addr_of_mut!((*d).ArcName) as *mut c_char, 1024, arc);
    put_wide(addr_of_mut!((*d).ArcNameW) as *mut wchar, 1024, arc);
    put_narrow(addr_of_mut!((*d).FileName) as *mut c_char, 1024, &h.name);
    put_wide(addr_of_mut!((*d).FileNameW) as *mut wchar, 1024, &h.name);
    common_header_fields!(d, h);
    addr_of_mut!((*d).PackSizeHigh).write_unaligned((h.pack_size >> 32) as u32);
    addr_of_mut!((*d).UnpSizeHigh).write_unaligned((h.unp_size >> 32) as u32);
    addr_of_mut!((*d).DictSize).write_unaligned(h.dict_kb);
    addr_of_mut!((*d).HashType).write_unaligned(h.hash_type);
    std::ptr::copy_nonoverlapping(h.hash.as_ptr(), addr_of_mut!((*d).Hash) as *mut u8, 32);
    addr_of_mut!((*d).RedirType).write_unaligned(h.redir_type);
    addr_of_mut!((*d).DirTarget).write_unaligned(h.dir_target);
    let redir = addr_of!((*d).RedirName).read_unaligned();
    let redir_cap = addr_of!((*d).RedirNameSize).read_unaligned() as usize;
    if !redir.is_null() && redir_cap > 0 {
        put_wide(redir, redir_cap, &h.redir_name);
    }
    addr_of_mut!((*d).MtimeLow).write_unaligned(h.mtime as u32);
    addr_of_mut!((*d).MtimeHigh).write_unaligned((h.mtime >> 32) as u32);
    addr_of_mut!((*d).CtimeLow).write_unaligned(h.ctime as u32);
    addr_of_mut!((*d).CtimeHigh).write_unaligned((h.ctime >> 32) as u32);
    addr_of_mut!((*d).AtimeLow).write_unaligned(h.atime as u32);
    addr_of_mut!((*d).AtimeHigh).write_unaligned((h.atime >> 32) as u32);
    let p = addr_of!((*d).ArcNameEx).read_unaligned();
    let cap = addr_of!((*d).ArcNameExSize).read_unaligned() as usize;
    if !p.is_null() && cap > 0 {
        put_wide(p, cap, arc);
    }
    let p = addr_of!((*d).FileNameEx).read_unaligned();
    let cap = addr_of!((*d).FileNameExSize).read_unaligned() as usize;
    if !p.is_null() && cap > 0 {
        put_wide(p, cap, &h.name);
    }
}

/// Reads the next header into a classic `RARHeaderData`.
///
/// # Safety
/// `handle` is a live handle from `RAROpen*` (or null); `d` must be a valid,
/// writable `RARHeaderData`.
#[no_mangle]
pub unsafe extern "system" fn RARReadHeader(handle: *mut c_void, d: *mut RARHeaderData) -> c_int {
    guard(ERAR_UNKNOWN, || {
        if d.is_null() {
            return ERAR_UNKNOWN;
        }
        let Some(h) = Handle::from_raw_mut(handle) else {
            return ERAR_UNKNOWN;
        };
        match h.read_header() {
            Ok(hd) => {
                fill_header(d, &h.arc_name, &hd);
                ERAR_SUCCESS
            }
            Err(c) => c,
        }
    })
}

/// Reads the next header into an extended `RARHeaderDataEx`.
///
/// # Safety
/// `handle` is a live handle from `RAROpen*` (or null); `d` must be a valid,
/// writable `RARHeaderDataEx`.
#[no_mangle]
pub unsafe extern "system" fn RARReadHeaderEx(
    handle: *mut c_void,
    d: *mut RARHeaderDataEx,
) -> c_int {
    guard(ERAR_UNKNOWN, || {
        if d.is_null() {
            return ERAR_UNKNOWN;
        }
        let Some(h) = Handle::from_raw_mut(handle) else {
            return ERAR_UNKNOWN;
        };
        match h.read_header() {
            Ok(hd) => {
                fill_header_ex(d, &h.arc_name, &hd);
                ERAR_SUCCESS
            }
            Err(c) => c,
        }
    })
}

/// Processes (extracts, tests or skips) the current header.
///
/// # Safety
/// `handle` is a live handle from `RAROpen*` (or null); `dest_path` and
/// `dest_name` must be null or NUL-terminated C strings.
#[no_mangle]
pub unsafe extern "system" fn RARProcessFile(
    handle: *mut c_void,
    op: c_int,
    dest_path: *mut c_char,
    dest_name: *mut c_char,
) -> c_int {
    guard(ERAR_UNKNOWN, || {
        let Some(h) = Handle::from_raw_mut(handle) else {
            return ERAR_UNKNOWN;
        };
        h.process_file(op, cstr_bytes(dest_path), cstr_bytes(dest_name))
    })
}

/// Wide-name variant of `RARProcessFile`.
///
/// # Safety
/// `handle` is a live handle from `RAROpen*` (or null); `dest_path` and
/// `dest_name` must be null or NUL-terminated wide strings.
#[no_mangle]
pub unsafe extern "system" fn RARProcessFileW(
    handle: *mut c_void,
    op: c_int,
    dest_path: *mut wchar,
    dest_name: *mut wchar,
) -> c_int {
    guard(ERAR_UNKNOWN, || {
        let Some(h) = Handle::from_raw_mut(handle) else {
            return ERAR_UNKNOWN;
        };
        let (p, n) = (wide_to_utf8(dest_path), wide_to_utf8(dest_name));
        h.process_file(op, p.as_deref(), n.as_deref())
    })
}

/// Registers the main progress/callback closure.
///
/// # Safety
/// `handle` is a live handle from `RAROpen*` (or null); `cb` is stored and
/// later called with `user`, so it must remain valid for the handle's lifetime.
#[no_mangle]
pub unsafe extern "system" fn RARSetCallback(handle: *mut c_void, cb: UNRARCALLBACK, user: LPARAM) {
    guard((), || {
        if let Some(h) = Handle::from_raw_mut(handle) {
            h.callback = cb;
            h.user_data = user;
        }
    })
}

/// Registers the change-volume handler.
///
/// # Safety
/// `handle` is a live handle from `RAROpen*` (or null); `p` must remain valid
/// for the handle's lifetime.
#[no_mangle]
pub unsafe extern "system" fn RARSetChangeVolProc(handle: *mut c_void, p: CHANGEVOLPROC) {
    guard((), || {
        if let Some(h) = Handle::from_raw_mut(handle) {
            h.change_vol = p;
        }
    })
}

/// Registers the data-delivery handler.
///
/// # Safety
/// `handle` is a live handle from `RAROpen*` (or null); `p` must remain valid
/// for the handle's lifetime.
#[no_mangle]
pub unsafe extern "system" fn RARSetProcessDataProc(handle: *mut c_void, p: PROCESSDATAPROC) {
    guard((), || {
        if let Some(h) = Handle::from_raw_mut(handle) {
            h.process_data = p;
        }
    })
}

/// Sets the decryption password.
///
/// # Safety
/// `handle` is a live handle from `RAROpen*` (or null); `password` must be
/// null or a NUL-terminated C string.
#[no_mangle]
pub unsafe extern "system" fn RARSetPassword(handle: *mut c_void, password: *mut c_char) {
    guard((), || {
        if let Some(h) = Handle::from_raw_mut(handle) {
            h.password = cstr_bytes(password)
                .filter(|p| !p.is_empty())
                .map(<[u8]>::to_vec);
        }
    })
}

#[no_mangle]
pub extern "system" fn RARGetDllVersion() -> c_int {
    RAR_DLL_VERSION
}
