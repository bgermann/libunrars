//! Mark of the Web: the source archive's security zone, carried to extracted files.
//!
//! A file a browser or another internet client saves can carry a
//! `Zone.Identifier` alternate data stream recording how Windows should treat
//! it. An archive downloaded from the internet is one: the caller's
//! `RAROpenArchiveDataEx.MarkOfTheWeb` output buffer receives the archive's
//! mark at open, and extraction stamps the same mark on each file it writes,
//! so an executable inside the archive is still treated as coming from the
//! internet, however it got to the disk.
//!
//! Only the security zone is carried: the `ZoneId` of the stream's
//! `[ZoneTransfer]` section, in the source's own line endings, as WinRAR 7.10
//! and later carry it (the download URLs stored beside the zone are private).
//! A stream whose zone cannot be read is carried whole rather than dropped,
//! so the extracted files are never left unmarked.
//!
//! The stamp is best-effort: a filesystem that cannot hold the stream, such
//! as FAT or exFAT, leaves those files unmarked rather than fail the
//! extraction. It lands as each file is created, before anything is written
//! to it, which is also before the extracted files take their archive times
//! (writing the stream is a write to the file and would move that time).
//! Directories are not marked, and the stamp is a no-op off Windows: this
//! library targets the platform where the `Zone.Identifier` stream lives.

use std::path::Path;

/// The stamp content for the file at `path`: its security zone alone, or its
/// whole `Zone.Identifier` stream when no zone can be read. `None` when the
/// platform has no stream or the file has none.
pub(crate) fn zone_of(path: &Path) -> Option<Vec<u8>> {
    // On Windows the mark lives in an alternate data stream; elsewhere there
    // is no stream to read, so nothing is carried.
    #[cfg(windows)]
    {
        let content = std::fs::read(stream_path(path)).ok()?;
        return Some(zone_value(&content).unwrap_or(content));
    }
    #[cfg(not(windows))]
    let _ = path;
    #[cfg(not(windows))]
    None
}

/// Stamps `content` on the regular file at `path`. Best-effort: a filesystem
/// without alternate data streams, such as FAT or exFAT, leaves the file as it
/// is, and the extraction result never depends on the mark landing.
pub(crate) fn stamp(path: &Path, content: &[u8]) {
    #[cfg(windows)]
    let _ = std::fs::write(stream_path(path), content);
    #[cfg(not(windows))]
    let _ = (path, content);
}

/// The `Zone.Identifier` stream beside `path`.
#[cfg(windows)]
fn stream_path(path: &Path) -> std::ffi::OsString {
    let mut stream = path.as_os_str().to_os_string();
    stream.push(":Zone.Identifier");
    stream
}

/// Of a `Zone.Identifier` stream, what carries its zone: a fresh stream
/// holding the `[ZoneTransfer]` section and the `ZoneId` it names, in the
/// source's own line endings. `None` when the stream names no zone.
///
/// Windows reads the stream as an INI file, so the section and key match
/// without regard to case or the spaces around them. It is written in the
/// ANSI code page or UTF-8, which match on bytes; a UTF-16 stream names no
/// zone here.
#[cfg(any(windows, test))]
fn zone_value(content: &[u8]) -> Option<Vec<u8>> {
    let zone_id = zone_id(content)?;
    let ending: &[u8] = if content.windows(2).any(|pair| pair == b"\r\n") {
        b"\r\n"
    } else {
        b"\n"
    };
    Some([b"[ZoneTransfer]", ending, b"ZoneId=", zone_id, ending].concat())
}

/// The value of the first `ZoneId` inside the `[ZoneTransfer]` section of a
/// `Zone.Identifier` stream, or `None` when the stream names no zone.
#[cfg(any(windows, test))]
fn zone_id(content: &[u8]) -> Option<&[u8]> {
    let mut in_transfer = false;
    for line in content.split(|&byte| byte == b'\n') {
        let line = line.trim_ascii();
        if let Some(section) = line.strip_prefix(b"[").and_then(|l| l.strip_suffix(b"]")) {
            if in_transfer {
                // A later section: the transfer section named no zone.
                return None;
            }
            in_transfer = section.trim_ascii().eq_ignore_ascii_case(b"ZoneTransfer");
        } else if in_transfer {
            let Some(equals) = line.iter().position(|&byte| byte == b'=') else {
                continue;
            };
            let (key, value) = line.split_at(equals);
            if key.trim_ascii().eq_ignore_ascii_case(b"ZoneId") {
                let value = value[1..].trim_ascii();
                if !value.is_empty() {
                    return Some(value);
                }
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_zone_value_alone_is_kept() {
        let content = b"[ZoneTransfer]\r\nZoneId=3\r\nReferrerUrl=https://example.com/in.rar\r\nHostUrl=https://example.com/in.rar\r\n";
        assert_eq!(
            zone_value(content).unwrap(),
            b"[ZoneTransfer]\r\nZoneId=3\r\n"
        );
    }

    #[test]
    fn the_stamp_uses_the_streams_own_line_endings() {
        assert_eq!(
            zone_value(b"[ZoneTransfer]\nZoneId=4\nHostUrl=http://x\n").unwrap(),
            b"[ZoneTransfer]\nZoneId=4\n"
        );
        assert_eq!(
            zone_value(b"[ZoneTransfer]\r\nZoneId=1\r\nHostUrl=http://x\r\n").unwrap(),
            b"[ZoneTransfer]\r\nZoneId=1\r\n"
        );
    }

    #[test]
    fn a_stream_without_a_transfer_section_names_no_zone() {
        assert_eq!(zone_value(b"ZoneId=3\r\n"), None);
        assert_eq!(zone_value(b"[Other]\r\nZoneId=3\r\n"), None);
    }

    #[test]
    fn a_transfer_section_without_a_zone_id_names_none() {
        assert_eq!(
            zone_value(b"[ZoneTransfer]\r\nReferrerUrl=https://x\r\n"),
            None
        );
        assert_eq!(
            zone_value(b"[ZoneTransfer]\r\n[Next]\r\nZoneId=3\r\n"),
            None
        );
    }

    #[test]
    fn a_zone_id_before_the_section_does_not_count() {
        assert_eq!(
            zone_value(b"ZoneId=2\r\n[ZoneTransfer]\r\nZoneId=3\r\n").unwrap(),
            b"[ZoneTransfer]\r\nZoneId=3\r\n"
        );
    }

    #[test]
    fn section_and_key_match_as_windows_reads_ini_files() {
        assert_eq!(
            zone_value(b"[zonetransfer]\r\nzoneid = 3\r\n").unwrap(),
            b"[ZoneTransfer]\r\nZoneId=3\r\n"
        );
        assert_eq!(
            zone_value(b"[ ZoneTransfer ]\nZONEID=4\n").unwrap(),
            b"[ZoneTransfer]\nZoneId=4\n"
        );
    }

    #[test]
    fn an_empty_zone_id_names_no_zone() {
        assert_eq!(zone_value(b"[ZoneTransfer]\r\nZoneId=\r\n"), None);
    }

    #[test]
    fn the_zone_value_survives_surrounding_whitespace() {
        assert_eq!(
            zone_value(b"[ZoneTransfer]\r\n   ZoneId=3   \r\n").unwrap(),
            b"[ZoneTransfer]\r\nZoneId=3\r\n"
        );
    }
}
