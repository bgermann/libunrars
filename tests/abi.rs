use rars::{ArchiveVersion, Builder};
use std::ffi::CString;
use std::mem::size_of;
use std::os::raw::{c_char, c_void};
use unrars::abi::*;
use unrars::*;

fn scratch(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("unrars-test-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn payload() -> Vec<u8> {
    (0..200_000u32)
        .flat_map(|i| (i % 251).to_le_bytes())
        .collect()
}

fn build(format: ArchiveVersion, solid: bool, password: Option<&[u8]>) -> Vec<u8> {
    let mut b = Builder::new(format)
        .solid(solid)
        .password(password.map(<[u8]>::to_vec));
    b.add_bytes(
        b"one.bin".to_vec(),
        payload(),
        Some(rars::Timestamp::from_unix_seconds(1_600_000_000)),
        Some(0o100640),
    )
    .unwrap();
    b.add_bytes(
        b"dir/two.txt".to_vec(),
        b"second".to_vec(),
        Some(rars::Timestamp::from_unix_seconds(1_600_000_000)),
        Some(0o100644),
    )
    .unwrap();
    b.to_bytes().unwrap()
}

unsafe fn open(path: &std::path::Path, mode: u32) -> (*mut c_void, u32) {
    let (h, result, _) = open_with_flags(path, mode);
    (h, result)
}

unsafe fn open_with_flags(path: &std::path::Path, mode: u32) -> (*mut c_void, u32, u32) {
    let name = CString::new(path.to_str().unwrap()).unwrap();
    let mut d: RAROpenArchiveDataEx = std::mem::zeroed();
    d.ArcName = name.as_ptr() as *mut c_char;
    d.OpenMode = mode;
    let h = RAROpenArchiveEx(&mut d);
    (h, d.OpenResult, d.Flags)
}

unsafe fn open_cb(
    path: &std::path::Path,
    mode: u32,
    cb: UNRARCALLBACK,
    user_data: LPARAM,
) -> (*mut c_void, u32) {
    let name = CString::new(path.to_str().unwrap()).unwrap();
    let mut d: RAROpenArchiveDataEx = std::mem::zeroed();
    d.ArcName = name.as_ptr() as *mut c_char;
    d.OpenMode = mode;
    d.Callback = cb;
    d.UserData = user_data;
    let h = RAROpenArchiveEx(&mut d);
    (h, d.OpenResult)
}

unsafe fn open_with_limits(
    path: &std::path::Path,
    mode: u32,
    max_disk: u32,
    max_alloc: u32,
    max_runtime: u32,
    cb: UNRARCALLBACK,
    user_data: LPARAM,
) -> (*mut c_void, u32) {
    let name = CString::new(path.to_str().unwrap()).unwrap();
    let mut d: RAROpenArchiveDataEx = std::mem::zeroed();
    d.ArcName = name.as_ptr() as *mut c_char;
    d.OpenMode = mode;
    d.MaxDiskWrite = max_disk;
    d.MaxAllocate = max_alloc;
    d.MaxRuntime = max_runtime;
    d.Callback = cb;
    d.UserData = user_data;
    let h = RAROpenArchiveEx(&mut d);
    (h, d.OpenResult)
}

unsafe fn header(h: *mut c_void) -> Result<Box<RARHeaderDataEx>, i32> {
    let mut hd: Box<RARHeaderDataEx> = Box::new(std::mem::zeroed());
    match RARReadHeaderEx(h, &mut *hd) {
        0 => Ok(hd),
        e => Err(e),
    }
}

fn name_of(hd: &RARHeaderDataEx) -> String {
    let n = hd.FileName;
    let bytes: Vec<u8> = n
        .iter()
        .take_while(|&&c| c != 0)
        .map(|&c| c as u8)
        .collect();
    String::from_utf8(bytes).unwrap()
}

/// Reads past service blocks, as callers that only care about files do.
unsafe fn header_skipping_services(h: *mut c_void) -> Result<Box<RARHeaderDataEx>, i32> {
    loop {
        let hd = header(h)?;
        if hd.Flags & RHDF_SERVICE == 0 {
            return Ok(hd);
        }
        assert_eq!(
            RARProcessFile(h, RAR_SKIP, std::ptr::null_mut(), std::ptr::null_mut()),
            ERAR_SUCCESS
        );
    }
}

#[test]
fn struct_layout_matches_libunrar() {
    // These are packed (`#pragma pack(1)`) layouts, so each size is a pure
    // function of the field counts, the pointer size and the `wchar` width,
    // mirroring `debian/dll.hpp`. Hardcoding the 64-bit numbers would fail on
    // i386, where every pointer-sized field (including `Callback` and
    // `UserData`) shrinks by four bytes; on 64-bit these formulas reproduce
    // 576 / 14340 / 36 / 176.
    let ptr = size_of::<*const c_char>();
    let wchar = size_of::<wchar>();

    // RARHeaderData: two 260-byte names, nine u32 fields, `CmtBuf` pointer,
    // then three trailing u32 fields.
    assert_eq!(size_of::<RARHeaderData>(), 260 * 2 + 9 * 4 + ptr + 3 * 4);

    // RARHeaderDataEx: two narrow and two wide 1024-unit names, 27 u32
    // fields, a 32-byte hash, four pointers, and a 982-entry u32 tail.
    assert_eq!(
        size_of::<RARHeaderDataEx>(),
        1024 * 2 * (1 + wchar) + 27 * 4 + 32 + 4 * ptr + 982 * 4
    );

    // RAROpenArchiveData: two pointers and five u32 fields.
    assert_eq!(size_of::<RAROpenArchiveData>(), 2 * ptr + 5 * 4);

    // RAROpenArchiveDataEx: seven pointer-sized fields plus ten u32 fields
    // and a 20-entry u32 tail.
    assert_eq!(size_of::<RAROpenArchiveDataEx>(), 7 * ptr + 10 * 4 + 20 * 4);
}

#[test]
fn extracts_every_format() {
    for (i, (format, solid)) in [
        (ArchiveVersion::Rar50, false),
        (ArchiveVersion::Rar50, true),
        (ArchiveVersion::Rar29, false),
        (ArchiveVersion::Rar29, true),
    ]
    .into_iter()
    .enumerate()
    {
        let dir = scratch(&format!("extract{i}"));
        let arc = dir.join("a.rar");
        std::fs::write(&arc, build(format, solid, None)).unwrap();
        let out = dir.join("out");
        let out_c = CString::new(out.to_str().unwrap()).unwrap();
        unsafe {
            let (h, res) = open(&arc, RAR_OM_EXTRACT);
            assert_eq!(res, 0);
            let mut names = Vec::new();
            loop {
                let hd = match header(h) {
                    Ok(hd) => hd,
                    Err(e) => {
                        assert_eq!(e, ERAR_END_ARCHIVE);
                        break;
                    }
                };
                if hd.Flags & RHDF_SERVICE != 0 {
                    assert_eq!(
                        RARProcessFile(h, RAR_SKIP, std::ptr::null_mut(), std::ptr::null_mut()),
                        ERAR_SUCCESS
                    );
                    continue;
                }
                names.push(name_of(&hd));
                assert_eq!(
                    RARProcessFile(
                        h,
                        RAR_EXTRACT,
                        out_c.as_ptr() as *mut _,
                        std::ptr::null_mut()
                    ),
                    0
                );
            }
            assert_eq!(RARCloseArchive(h), 0);
            assert_eq!(names, ["one.bin", "dir/two.txt"]);
        }
        assert_eq!(std::fs::read(out.join("one.bin")).unwrap(), payload());
        assert_eq!(std::fs::read(out.join("dir/two.txt")).unwrap(), b"second");
        let meta = std::fs::metadata(out.join("one.bin")).unwrap();
        let mtime = meta
            .modified()
            .unwrap()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap();
        if format == ArchiveVersion::Rar50 {
            assert!(
                mtime.as_secs().abs_diff(1_600_000_000) <= 2,
                "{format:?} {}",
                mtime.as_secs()
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[test]
fn skipping_then_extracting_later_member_works_when_solid() {
    let dir = scratch("solid-skip");
    let arc = dir.join("a.rar");
    std::fs::write(&arc, build(ArchiveVersion::Rar50, true, None)).unwrap();
    let out = CString::new(dir.join("out").to_str().unwrap()).unwrap();
    unsafe {
        let (h, _) = open(&arc, RAR_OM_EXTRACT);
        header_skipping_services(h).unwrap();
        assert_eq!(
            RARProcessFile(h, RAR_SKIP, std::ptr::null_mut(), std::ptr::null_mut()),
            0
        );
        header_skipping_services(h).unwrap();
        assert_eq!(
            RARProcessFile(h, RAR_EXTRACT, out.as_ptr() as *mut _, std::ptr::null_mut()),
            0
        );
        RARCloseArchive(h);
    }
    assert_eq!(
        std::fs::read(dir.join("out/dir/two.txt")).unwrap(),
        b"second"
    );
    assert!(!dir.join("out/one.bin").exists());
}

#[test]
fn passwords() {
    let dir = scratch("password");
    let arc = dir.join("a.rar");
    std::fs::write(&arc, build(ArchiveVersion::Rar50, false, Some(b"pw"))).unwrap();
    let out = CString::new(dir.join("out").to_str().unwrap()).unwrap();
    unsafe {
        for (pw, expected) in [
            ("pw", 0),
            ("nope", ERAR_BAD_PASSWORD),
            ("", ERAR_MISSING_PASSWORD),
        ] {
            let (h, res) = open(&arc, RAR_OM_EXTRACT);
            assert_eq!(res, 0);
            let pw = CString::new(pw).unwrap();
            RARSetPassword(h, pw.as_ptr() as *mut _);
            let hd = header_skipping_services(h).unwrap();
            let flags = hd.Flags;
            assert_ne!(flags & RHDF_ENCRYPTED, 0);
            let code = RARProcessFile(h, RAR_TEST, out.as_ptr() as *mut _, std::ptr::null_mut());
            assert_eq!(code, expected);
            RARCloseArchive(h);
        }
    }
}

#[test]
fn encrypted_headers_open_without_password() {
    let dir = scratch("encrypted-headers");
    let arc = dir.join("a.rar");
    let mut b = Builder::new(ArchiveVersion::Rar50)
        .password(Some(b"pw".to_vec()))
        .header_encryption(true);
    b.add_bytes(
        b"one.bin".to_vec(),
        payload(),
        Some(rars::Timestamp::from_unix_seconds(1_600_000_000)),
        Some(0o100640),
    )
    .unwrap();
    std::fs::write(&arc, b.to_bytes().unwrap()).unwrap();

    unsafe {
        // As in libunrar, the archive opens even though the headers cannot be
        // decrypted yet. The password may arrive later through RARSetPassword.
        let (h, res, flags) = open_with_flags(&arc, RAR_OM_LIST);
        assert_eq!(res, 0);
        assert!(!h.is_null());
        assert_ne!(flags & ROADF_ENCHEADERS, 0);
        assert_eq!(header(h).err(), Some(ERAR_MISSING_PASSWORD));

        let pw = CString::new("pw").unwrap();
        RARSetPassword(h, pw.as_ptr() as *mut _);
        let hd = header_skipping_services(h).unwrap();
        assert_eq!(name_of(&hd), "one.bin");
        assert_eq!(RARCloseArchive(h), 0);
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn processdata_callback_can_abort() {
    unsafe extern "system" fn cb(msg: u32, _ud: isize, _p1: isize, _p2: isize) -> i32 {
        if msg == UCM_PROCESSDATA {
            -1
        } else {
            0
        }
    }
    let dir = scratch("abort");
    let arc = dir.join("a.rar");
    std::fs::write(&arc, build(ArchiveVersion::Rar29, false, None)).unwrap();
    unsafe {
        let (h, _) = open(&arc, RAR_OM_EXTRACT);
        RARSetCallback(h, Some(cb), 0);
        header(h).unwrap();
        assert_eq!(
            RARProcessFile(h, RAR_TEST, std::ptr::null_mut(), std::ptr::null_mut()),
            ERAR_UNKNOWN
        );
        RARCloseArchive(h);
    }
}

#[test]
fn legacy_unix_symlink_is_reported_and_extracted() {
    use rars::rar15_40::{write_stored_archive, StoredEntry, WriterOptions};

    unsafe extern "system" fn cb(msg: u32, ud: isize, _p1: isize, _p2: isize) -> i32 {
        if msg == UCM_PROCESSDATA {
            unsafe { *(ud as *mut u32) += 1 };
        }
        0
    }

    let dir = scratch("legacy-link");
    let arc = dir.join("a.rar");
    let entry = StoredEntry {
        name: b"link",
        data: b"target.txt",
        file_time: 0,
        file_attr: 0o120777,
        host_os: 3,
        password: None,
        file_comment: None,
    };
    let bytes = write_stored_archive(
        &[entry],
        WriterOptions::new(ArchiveVersion::Rar40, rars::FeatureSet::store_only()),
    )
    .unwrap();
    std::fs::write(&arc, bytes).unwrap();

    let out = dir.join("out");
    let out_c = CString::new(out.to_str().unwrap()).unwrap();
    let mut chunks = 0u32;
    unsafe {
        let (h, res) = open(&arc, RAR_OM_EXTRACT);
        assert_eq!(res, 0);
        RARSetCallback(h, Some(cb), &mut chunks as *mut u32 as isize);
        let hd = header(h).unwrap();
        assert_eq!(name_of(&hd), "link");
        let redir_type = hd.RedirType;
        assert_eq!(redir_type, 1);
        // Link payloads are consumed silently, as in libunrar.
        assert_eq!(
            RARProcessFile(h, RAR_TEST, out_c.as_ptr() as *mut _, std::ptr::null_mut()),
            0
        );
        assert_eq!(chunks, 0);
        assert_eq!(RARCloseArchive(h), 0);
    }
    unsafe {
        let (h, res) = open(&arc, RAR_OM_EXTRACT);
        assert_eq!(res, 0);
        header(h).unwrap();
        assert_eq!(
            RARProcessFile(
                h,
                RAR_EXTRACT,
                out_c.as_ptr() as *mut _,
                std::ptr::null_mut()
            ),
            0
        );
        assert_eq!(RARCloseArchive(h), 0);
    }
    #[cfg(unix)]
    assert_eq!(
        std::fs::read_link(out.join("link")).unwrap(),
        std::path::Path::new("target.txt")
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn open_errors() {
    let dir = scratch("errors");
    unsafe {
        let (h, res) = open(&dir.join("missing.rar"), RAR_OM_EXTRACT);
        assert!(h.is_null());
        assert_eq!(res as i32, ERAR_EOPEN);
        std::fs::write(dir.join("junk.rar"), vec![7u8; 4096]).unwrap();
        let (h, res) = open(&dir.join("junk.rar"), RAR_OM_EXTRACT);
        assert!(h.is_null());
        assert_eq!(res as i32, ERAR_BAD_ARCHIVE);
    }
    assert_eq!(RARGetDllVersion(), RAR_DLL_VERSION);
}

#[test]
fn service_headers_are_listed_and_skipped() {
    let dir = scratch("services");
    let arc = dir.join("a.rar");
    let mut b = Builder::new(ArchiveVersion::Rar50)
        .comment(Some(b"archive note".to_vec()))
        .recovery_percent(Some(5));
    b.add_bytes(b"file.txt".to_vec(), b"payload".to_vec(), None, None)
        .unwrap();
    std::fs::write(&arc, b.to_bytes().unwrap()).unwrap();

    unsafe {
        let (h, res) = open(&arc, RAR_OM_LIST);
        assert_eq!(res, 0);
        let mut services = Vec::new();
        let mut files = Vec::new();
        loop {
            let hd = match header(h) {
                Ok(hd) => hd,
                Err(e) => {
                    assert_eq!(e, ERAR_END_ARCHIVE);
                    break;
                }
            };
            let flags = hd.Flags;
            let size = hd.UnpSize;
            let file_time = hd.FileTime;
            let mtime = hd.MtimeLow;
            let name = name_of(&hd);
            if flags & RHDF_SERVICE != 0 {
                services.push((name, size, file_time, mtime));
            } else {
                files.push(name);
            }
            assert_eq!(
                RARProcessFile(h, RAR_SKIP, std::ptr::null_mut(), std::ptr::null_mut()),
                ERAR_SUCCESS
            );
        }
        assert_eq!(files, ["file.txt"]);
        assert!(services
            .iter()
            .any(|(name, size, _, _)| name == "CMT" && *size > 0));
        assert!(services
            .iter()
            .all(|(_, _, file_time, mtime)| *file_time == 0 && *mtime == 0));
        assert_eq!(RARCloseArchive(h), 0);
    }

    let out = CString::new(dir.join("out").to_str().unwrap()).unwrap();
    unsafe {
        let (h, res) = open(&arc, RAR_OM_EXTRACT);
        assert_eq!(res, 0);
        let hd = header_skipping_services(h).unwrap();
        assert_eq!(name_of(&hd), "file.txt");
        assert_eq!(
            RARProcessFile(h, RAR_EXTRACT, out.as_ptr() as *mut _, std::ptr::null_mut()),
            0
        );
        assert_eq!(RARCloseArchive(h), 0);
    }
    assert_eq!(std::fs::read(dir.join("out/file.txt")).unwrap(), b"payload");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn large_dictionary_under_limit_is_not_prompted() {
    unsafe extern "system" fn spy(msg: u32, ud: isize, _p1: isize, _p2: isize) -> i32 {
        if msg == UCM_LARGEDICT {
            *(ud as *mut i32) += 1;
        }
        1
    }
    let dir = scratch("dict-ok");
    let arc = dir.join("a.rar");
    let data: Vec<u8> = (0..500_000u32).map(|i| (i % 251) as u8).collect();
    let mut b = Builder::new(ArchiveVersion::Rar50).dictionary_size(Some(2 * 1024 * 1024));
    b.add_bytes(b"one.bin".to_vec(), data, None, None).unwrap();
    std::fs::write(&arc, b.to_bytes().unwrap()).unwrap();

    unsafe {
        let mut prompted = 0i32;
        let (h, res) = open_cb(
            &arc,
            RAR_OM_EXTRACT,
            Some(spy),
            &mut prompted as *mut i32 as isize,
        );
        assert_eq!(res, 0);
        let hd = header_skipping_services(h).unwrap();
        let dict_kb = hd.DictSize;
        assert_eq!(dict_kb, 2048);
        assert_eq!(
            RARProcessFile(h, RAR_TEST, std::ptr::null_mut(), std::ptr::null_mut()),
            0
        );
        RARCloseArchive(h);
        // A 2 MiB dictionary is far below the 4 GiB ceiling: no prompt.
        assert_eq!(prompted, 0);
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// A RAR 7 archive whose member declares a 5 GiB dictionary; storage level
/// keeps the writer's memory footprint negligible.
///
/// The whole scenario only exists on 64-bit targets: a dictionary that large
/// (any value over the 4 GiB gate) cannot be represented or decoded in a
/// 32-bit address space, so there is no 32-bit meaning to test.
#[cfg(target_pointer_width = "64")]
fn build_big_dict() -> Vec<u8> {
    use rars::rar50::{ArchiveEntry, Rar50Writer, WriterOptions};
    use rars::{EntrySource, FeatureSet};
    let writer = Rar50Writer::new(
        WriterOptions::new(ArchiveVersion::Rar70, FeatureSet::default())
            .with_dictionary_size(5 * 1024 * 1024 * 1024)
            .with_compression_level(0),
    );
    let writer = writer.entry(ArchiveEntry::new(
        b"tiny.txt".to_vec(),
        EntrySource::from_bytes(b"hello".to_vec()),
    ));
    writer.finish().unwrap()
}

/// See `build_big_dict`: only 64-bit targets can build (and later decode) an
/// archive whose dictionary exceeds this platform's address space.
#[cfg(target_pointer_width = "64")]
#[test]
fn large_dictionary_over_limit_prompts_via_callback() {
    unsafe extern "system" fn refuse_cb(msg: u32, ud: isize, p1: isize, p2: isize) -> i32 {
        if msg == UCM_LARGEDICT {
            // Record (seen, p1, p2) and refuse the allocation.
            let s = &mut *(ud as *mut (i32, isize, isize));
            s.0 += 1;
            s.1 = p1;
            s.2 = p2;
        }
        0
    }
    unsafe extern "system" fn grant_cb(msg: u32, ud: isize, _p1: isize, _p2: isize) -> i32 {
        if msg == UCM_LARGEDICT {
            *(ud as *mut i32) += 1;
        }
        1
    }
    let dir = scratch("bigdict");
    let arc = dir.join("a.rar");
    std::fs::write(&arc, build_big_dict()).unwrap();

    unsafe {
        // A callback that refuses must be consulted (with P1/P2 in KiB) and
        // the extraction refused with ERAR_LARGE_DICT.
        let mut state = (0i32, 0isize, 0isize);
        let (h, res) = open_cb(
            &arc,
            RAR_OM_EXTRACT,
            Some(refuse_cb),
            &mut state as *mut (i32, isize, isize) as isize,
        );
        assert_eq!(res, 0);
        header_skipping_services(h).unwrap();
        assert_eq!(
            RARProcessFile(h, RAR_TEST, std::ptr::null_mut(), std::ptr::null_mut()),
            ERAR_LARGE_DICT
        );
        RARCloseArchive(h);
        assert_eq!(state, (1, 5 * 1024 * 1024, 4 * 1024 * 1024));
    }

    let out2 = dir.join("out2");
    let out2_c = CString::new(out2.to_str().unwrap()).unwrap();
    unsafe {
        // A callback that grants lets the extraction proceed, once.
        let mut prompted = 0i32;
        let (h, res) = open_cb(
            &arc,
            RAR_OM_EXTRACT,
            Some(grant_cb),
            &mut prompted as *mut i32 as isize,
        );
        assert_eq!(res, 0);
        header_skipping_services(h).unwrap();
        assert_eq!(
            RARProcessFile(
                h,
                RAR_EXTRACT,
                out2_c.as_ptr() as *mut _,
                std::ptr::null_mut()
            ),
            0
        );
        RARCloseArchive(h);
        assert_eq!(prompted, 1);
    }
    assert_eq!(std::fs::read(out2.join("tiny.txt")).unwrap(), b"hello");

    unsafe {
        // Without any callback the extraction is refused outright.
        let (h, res) = open(&arc, RAR_OM_EXTRACT);
        assert_eq!(res, 0);
        header_skipping_services(h).unwrap();
        assert_eq!(
            RARProcessFile(h, RAR_TEST, std::ptr::null_mut(), std::ptr::null_mut()),
            ERAR_LARGE_DICT
        );
        RARCloseArchive(h);
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// A member whose decoded size is large enough to exercise several extraction
/// steps; periodic data keeps the writer fast.
fn build_jumbo() -> Vec<u8> {
    let data: Vec<u8> = (0..12_000_000u32).map(|i| (i % 251) as u8).collect();
    let mut b = Builder::new(ArchiveVersion::Rar50);
    b.add_bytes(b"big.bin".to_vec(), data, None, None).unwrap();
    b.to_bytes().unwrap()
}

#[test]
fn max_allocate_bounds_reader_workspace() {
    let dir = scratch("max-alloc");
    let arc = dir.join("a.rar");
    std::fs::write(&arc, build_jumbo()).unwrap();
    unsafe {
        // A 1 MiB workspace budget is too small for this 12 MiB member under
        // rars' streaming decoder, so the request fails with a user limit.
        let (h, res) = open_with_limits(&arc, RAR_OM_EXTRACT, 0, 1, 0, None, 0);
        assert_eq!(res, 0);
        header_skipping_services(h).unwrap();
        assert_eq!(
            RARProcessFile(h, RAR_TEST, std::ptr::null_mut(), std::ptr::null_mut()),
            ERAR_USER_LIMIT
        );
        RARCloseArchive(h);

        // A roomy budget (and unlimited) both extract the same archive fine.
        for mb in [64u32, 0u32] {
            let dir2 = scratch(&format!("max-alloc-{mb}"));
            let (h, res) = open_with_limits(&arc, RAR_OM_EXTRACT, 0, mb, 0, None, 0);
            assert_eq!(res, 0);
            header_skipping_services(h).unwrap();
            let out_c = CString::new(dir2.join("out").to_str().unwrap()).unwrap();
            assert_eq!(
                RARProcessFile(
                    h,
                    RAR_EXTRACT,
                    out_c.as_ptr() as *mut _,
                    std::ptr::null_mut()
                ),
                0,
                "budget {mb} MiB"
            );
            RARCloseArchive(h);
            assert_eq!(
                std::fs::read(dir2.join("out/big.bin")).unwrap().len(),
                12_000_000,
                "budget {mb} MiB"
            );
            let _ = std::fs::remove_dir_all(&dir2);
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn max_runtime_aborts_extraction() {
    unsafe extern "system" fn burn_cb(msg: u32, _ud: isize, _p1: isize, _p2: isize) -> i32 {
        if msg == UCM_PROCESSDATA {
            // Consume CPU (not merely wall time) so the process clock advances;
            // the MaxRuntime timer watches that clock, exactly like libunrar.
            let deadline = std::time::Instant::now() + std::time::Duration::from_millis(300);
            let mut x = 0u64;
            while std::time::Instant::now() < deadline {
                x = x
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407);
                std::hint::black_box(x);
            }
        }
        1
    }
    let dir = scratch("max-runtime");
    let arc = dir.join("a.rar");
    std::fs::write(&arc, build_jumbo()).unwrap();
    unsafe {
        let (h, res) = open_with_limits(&arc, RAR_OM_EXTRACT, 0, 0, 1, Some(burn_cb), 0);
        assert_eq!(res, 0);
        header_skipping_services(h).unwrap();
        // The callback burns ~300 ms of CPU per chunk, so the 1 s budget is
        // reliably exhausted while the 12 MiB member decodes.
        let code = RARProcessFile(h, RAR_TEST, std::ptr::null_mut(), std::ptr::null_mut());
        assert_eq!(code as i32, ERAR_USER_LIMIT);
        // Once the budget is exhausted every further call fails immediately.
        assert_eq!(header(h).err(), Some(ERAR_USER_LIMIT));
        RARCloseArchive(h);
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn max_runtime_with_room_to_spare_succeeds() {
    let dir = scratch("max-runtime-ok");
    let arc = dir.join("a.rar");
    std::fs::write(&arc, build(ArchiveVersion::Rar50, false, None)).unwrap();
    unsafe {
        let (h, res) = open_with_limits(&arc, RAR_OM_EXTRACT, 0, 0, 60, None, 0);
        assert_eq!(res, 0);
        header_skipping_services(h).unwrap();
        assert_eq!(
            RARProcessFile(h, RAR_TEST, std::ptr::null_mut(), std::ptr::null_mut()),
            0
        );
        RARCloseArchive(h);
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn mark_of_the_web_buffer_is_filled_and_never_breaks_extraction() {
    let dir = scratch("motw");
    let arc = dir.join("a.rar");
    std::fs::write(&arc, build(ArchiveVersion::Rar50, false, None)).unwrap();
    // The caller's MarkOfTheWeb buffer is a plain wide string, written empty
    // when the archive has no mark (there are no Zone.Identifier streams
    // outside Windows). The plumbing is exercised on every platform.
    let mut mark = vec![0xdead as wchar; 700];
    let out = CString::new(dir.join("out").to_str().unwrap()).unwrap();
    unsafe {
        let name = CString::new(arc.to_str().unwrap()).unwrap();
        let mut d: RAROpenArchiveDataEx = std::mem::zeroed();
        d.ArcName = name.as_ptr() as *mut c_char;
        d.OpenMode = RAR_OM_EXTRACT;
        d.MarkOfTheWeb = mark.as_mut_ptr();
        let h = RAROpenArchiveEx(&mut d);
        assert_eq!(std::ptr::addr_of!(d.OpenResult).read_unaligned(), 0);
        assert!(!h.is_null());
        assert_eq!(
            mark[0],
            0 as wchar,
            "an archive without a mark yields an empty string"
        );
        header_skipping_services(h).unwrap();
        assert_eq!(
            RARProcessFile(h, RAR_EXTRACT, out.as_ptr() as *mut _, std::ptr::null_mut()),
            0
        );
        assert_eq!(RARCloseArchive(h), 0);
    }
    assert_eq!(std::fs::read(dir.join("out/one.bin")).unwrap(), payload());
    let _ = std::fs::remove_dir_all(&dir);
}
