//! Streaming SHA-256 of cleartext files with bounded memory.

use std::collections::BTreeMap;
use std::io::{self, Read};
use std::path::Path;

use lockwell_core::error::is_network_error;
use lockwell_core::{CancelToken, ErrorCode, LwError, LwResult, Progress, ProgressPhase, ProgressSink};
use sha2::{Digest, Sha256};

use crate::fsx::{self, is_unsafe_path_error};
use crate::scan::{Inventory, InventoryKind};

/// Read buffer size.
const BUFFER_BYTES: usize = 1024 * 1024;
/// Cancellation is checked each time this many bytes have been read.
const CANCEL_CHECK_BYTES: u64 = 64 * 1024 * 1024;

/// Size and SHA-256 of one file's content.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FileDigest {
    pub size: u64,
    pub sha256: [u8; 32],
}

impl FileDigest {
    pub fn sha256_hex(&self) -> String {
        hex::encode(self.sha256)
    }

    /// Parse a lowercase 64 character hex digest (as sent by the engine worker).
    pub fn from_hex(size: u64, hex_digest: &str) -> Option<FileDigest> {
        if hex_digest.len() != 64 || !hex_digest.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
            return None;
        }
        let mut sha256 = [0u8; 32];
        hex::decode_to_slice(hex_digest, &mut sha256).ok()?;
        Some(FileDigest { size, sha256 })
    }
}

fn hash_error(path: &Path, err: &io::Error) -> LwError {
    let context = format!("hashing {}", path.display());
    if is_unsafe_path_error(err) {
        return LwError::new(ErrorCode::PathUnsafe, format!("{context}: {err}"));
    }
    // Checked before `NotFound`: an unreachable share (Windows os error 53 or 67) has that
    // kind too, and a lost connection isn't a changed tree.
    if is_network_error(err) {
        return LwError::from_io(ErrorCode::NetworkUnavailable, &context, err);
    }
    if matches!(err.kind(), io::ErrorKind::NotFound | io::ErrorKind::IsADirectory) {
        // The caller expected a regular file here, so the tree changed.
        return LwError::new(ErrorCode::SourceChanged, format!("{context}: the file is gone or replaced"));
    }
    fsx::map_io_error(ErrorCode::Internal, &context, err)
}

/// Hash one regular file opened with [`crate::fsx::open_read_nofollow`], 1 MiB buffer.
/// Checks `cancel` every 64 MiB.
///
/// Errors: `PATH_UNSAFE` for a link or reparse point, `SOURCE_CHANGED` if the file is
/// missing or now a directory, `CANCELLED`, and I/O classification otherwise.
pub fn hash_file(path: &Path, cancel: &CancelToken) -> LwResult<FileDigest> {
    cancel.check()?;
    let mut file = fsx::open_read_nofollow(path).map_err(|e| hash_error(path, &e))?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; BUFFER_BYTES];
    let mut size: u64 = 0;
    let mut next_check = CANCEL_CHECK_BYTES;
    loop {
        let n = match file.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(hash_error(path, &e)),
        };
        hasher.update(&buf[..n]);
        size += n as u64;
        if size >= next_check {
            cancel.check()?;
            next_check = next_check.saturating_add(CANCEL_CHECK_BYTES);
        }
    }
    Ok(FileDigest { size, sha256: hasher.finalize().into() })
}

/// Hash every file in `inventory` (relative to `inventory.root`). Keys are NFC keys.
/// Reports `ProgressPhase::Verifying` progress. Fails with `SOURCE_CHANGED` if a file's
/// size differs from the inventory.
pub fn hash_inventory_files(
    inventory: &Inventory,
    progress: &mut dyn ProgressSink,
    cancel: &CancelToken,
) -> LwResult<BTreeMap<String, FileDigest>> {
    let mut report = Progress {
        phase: ProgressPhase::Verifying,
        files_done: 0,
        files_total: inventory.files,
        bytes_done: 0,
        bytes_total: inventory.bytes,
    };
    progress.report(report);
    let mut out = BTreeMap::new();
    for entry in inventory.entries.iter().filter(|e| e.kind == InventoryKind::File) {
        cancel.check()?;
        let path = entry.rel.to_native(&inventory.root);
        let digest = hash_file(&path, cancel)?;
        let key = entry.rel.nfc_key();
        if digest.size != entry.size {
            return Err(LwError::new(
                ErrorCode::SourceChanged,
                format!("'{key}' is {} bytes now, {} bytes when it was scanned", digest.size, entry.size),
            ));
        }
        out.insert(key, digest);
        report.files_done += 1;
        report.bytes_done = report.bytes_done.saturating_add(digest.size);
        progress.report(report);
    }
    Ok(out)
}
