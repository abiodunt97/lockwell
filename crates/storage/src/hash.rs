//! Streaming SHA-256 of cleartext files with bounded memory.

use std::collections::BTreeMap;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc;

use lockwell_core::error::is_network_error;
use lockwell_core::{CancelToken, ErrorCode, LwError, LwResult, Progress, ProgressPhase, ProgressSink};
use sha2::{Digest, Sha256};

use crate::fsx::{self, is_unsafe_path_error};
use crate::scan::{Inventory, InventoryKind};
use crate::sys::{self, Others};

/// Read buffer size.
const BUFFER_BYTES: usize = 1024 * 1024;
/// Cancellation is checked each time this many bytes have been read.
const CANCEL_CHECK_BYTES: u64 = 64 * 1024 * 1024;
/// Files hashed at once by [`hash_files`]. A few are enough to keep an SSD busy and to overlap
/// the time each small file waits for the disk and for virus scanners, without making a hard
/// disk seek between many files. The engine worker copies as many at once (`TreeOps.THREADS`).
pub const HASH_THREADS: usize = 4;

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
    if sys::is_sharing_violation(err) {
        return LwError::new(
            ErrorCode::ItemBusy,
            format!("{} is {}", path.display(), lockwell_core::error::OPEN_IN_A_PROGRAM),
        );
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

/// Hash one regular file, never following a link, with a 1 MiB buffer. Checks `cancel` every
/// 64 MiB.
///
/// On Windows a file another program can write to right now is refused: one it has open for
/// writing, or mapped into its memory, even with its handle closed. A write through a mapping
/// changes neither size nor time, so a digest of such a file would prove nothing later. While
/// it's read, no other program can open it for writing.
///
/// Errors: `PATH_UNSAFE` for a link or reparse point, `SOURCE_CHANGED` if the file is
/// missing or now a directory, `ITEM_BUSY` when another program can write to it, `CANCELLED`,
/// and I/O classification otherwise.
pub fn hash_file(path: &Path, cancel: &CancelToken) -> LwResult<FileDigest> {
    hash_file_with(path, Others::Readers, cancel, &mut vec![0u8; BUFFER_BYTES])
}

/// [`hash_file`] through the caller's buffer, so a thread hashing many files allocates it once.
fn hash_file_with(path: &Path, others: Others, cancel: &CancelToken, buf: &mut [u8]) -> LwResult<FileDigest> {
    cancel.check()?;
    let mut file = sys::open_read_alone(path, others).map_err(|e| hash_error(path, &e))?;
    let mut hasher = Sha256::new();
    let mut size: u64 = 0;
    let mut next_check = CANCEL_CHECK_BYTES;
    loop {
        let n = match file.read(buf) {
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

/// Hashes the file at `path(i)` for every `i` in `0..count`, up to [`HASH_THREADS`] at once,
/// and returns 1 result per index, in index order. `done` is called on this thread for each
/// file as it finishes, in the order they finish.
///
/// Once `stops` is true for a result, files after it that haven't started are skipped (`None`),
/// and files before it all finish. So a caller that goes through the results in order and stops
/// at the first result `stops` is true for gets the answer it would get hashing 1 file at a time.
pub fn hash_files(
    count: usize,
    path: impl Fn(usize) -> PathBuf + Sync,
    stops: impl Fn(usize, &LwResult<FileDigest>) -> bool + Sync,
    done: &mut dyn FnMut(usize, &LwResult<FileDigest>),
    cancel: &CancelToken,
) -> Vec<Option<LwResult<FileDigest>>> {
    hash_files_with(Others::Readers, count, path, stops, done, cancel)
}

fn hash_files_with(
    others: Others,
    count: usize,
    path: impl Fn(usize) -> PathBuf + Sync,
    stops: impl Fn(usize, &LwResult<FileDigest>) -> bool + Sync,
    done: &mut dyn FnMut(usize, &LwResult<FileDigest>),
    cancel: &CancelToken,
) -> Vec<Option<LwResult<FileDigest>>> {
    let mut results: Vec<Option<LwResult<FileDigest>>> = (0..count).map(|_| None).collect();
    let threads = HASH_THREADS.min(count);
    if threads <= 1 {
        let mut buf = vec![0u8; BUFFER_BYTES];
        for (i, slot) in results.iter_mut().enumerate() {
            let result = hash_file_with(&path(i), others, cancel, &mut buf);
            done(i, &result);
            let stop = stops(i, &result);
            *slot = Some(result);
            if stop {
                break;
            }
        }
        return results;
    }
    let next = AtomicUsize::new(0);
    let first_stop = AtomicUsize::new(usize::MAX);
    let (tx, rx) = mpsc::channel();
    std::thread::scope(|scope| {
        for _ in 0..threads {
            let tx = tx.clone();
            let (next, first_stop, path, stops) = (&next, &first_stop, &path, &stops);
            scope.spawn(move || {
                let mut buf = vec![0u8; BUFFER_BYTES];
                loop {
                    // Indexes are taken in order, so every index before a stop is taken (and
                    // finished) before anything after it is skipped.
                    let i = next.fetch_add(1, Ordering::SeqCst);
                    if i >= count || i > first_stop.load(Ordering::SeqCst) {
                        break;
                    }
                    let result = hash_file_with(&path(i), others, cancel, &mut buf);
                    if stops(i, &result) {
                        first_stop.fetch_min(i, Ordering::SeqCst);
                    }
                    if tx.send((i, result)).is_err() {
                        break;
                    }
                }
            });
        }
        drop(tx);
        for (i, result) in rx {
            done(i, &result);
            results[i] = Some(result);
        }
    });
    results
}

/// Hash every file in `inventory` (relative to `inventory.root`), up to [`HASH_THREADS`] at
/// once. Keys are NFC keys. Reports `ProgressPhase::Verifying` progress. Fails with
/// `SOURCE_CHANGED` if a file's size differs from the inventory. The error is the one of the
/// first file in inventory order that fails, as if the files were hashed 1 at a time.
pub fn hash_inventory_files(
    inventory: &Inventory,
    progress: &mut dyn ProgressSink,
    cancel: &CancelToken,
) -> LwResult<BTreeMap<String, FileDigest>> {
    hash_inventory_with(Others::Readers, inventory, progress, cancel)
}

/// [`hash_inventory_files`] that also fails with `ITEM_BUSY` when any program has one of the
/// files open, even only for reading (Windows). Windows doesn't rename a folder while a file
/// in it is open, so this finds it before a long copy instead of after it.
pub fn hash_unused_inventory_files(
    inventory: &Inventory,
    progress: &mut dyn ProgressSink,
    cancel: &CancelToken,
) -> LwResult<BTreeMap<String, FileDigest>> {
    hash_inventory_with(Others::Nobody, inventory, progress, cancel)
}

fn hash_inventory_with(
    others: Others,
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
    let files: Vec<_> = inventory.entries.iter().filter(|e| e.kind == InventoryKind::File).collect();
    let size_differs = |i: usize, result: &LwResult<FileDigest>| matches!(result, Ok(d) if d.size != files[i].size);
    let results = hash_files_with(
        others,
        files.len(),
        |i| files[i].rel.to_native(&inventory.root),
        |i, result| result.is_err() || size_differs(i, result),
        &mut |i, result| {
            if result.is_ok() && !size_differs(i, result) {
                report.files_done += 1;
                report.bytes_done = report.bytes_done.saturating_add(files[i].size);
                progress.report(report);
            }
        },
        cancel,
    );
    let mut out = BTreeMap::new();
    for (entry, result) in files.iter().zip(results) {
        let key = entry.rel.nfc_key();
        let digest =
            result.ok_or_else(|| LwError::new(ErrorCode::Internal, "a file before a failed one wasn't hashed"))??;
        if digest.size != entry.size {
            return Err(LwError::new(
                ErrorCode::SourceChanged,
                format!("'{key}' is {} bytes now, {} bytes when it was scanned", digest.size, entry.size),
            ));
        }
        out.insert(key, digest);
    }
    Ok(out)
}
