//! Free space queries. Works for local volumes and SMB shares (Windows
//! `GetDiskFreeSpaceExW` handles UNC paths. Unix `statvfs`).

use std::io;
use std::path::Path;

use crate::sys;

/// Cryptomator format 8 file content chunk size (cleartext bytes per chunk).
const CHUNK_BYTES: u64 = 32 * 1024;
/// Per-chunk ciphertext overhead: 12 byte nonce plus 16 byte tag, rounded up for safety.
const CHUNK_OVERHEAD: u64 = 48;
/// Per-file header overhead.
const HEADER_BYTES: u64 = 68;
/// Allocation unit (cluster or block) of NTFS, ext4, APFS and most SMB servers. A file
/// fills whole units, so each one can take up to this much more than its bytes.
const ALLOCATION_UNIT_BYTES: u64 = 4096;
/// Fixed margin on top of everything else.
const MARGIN_BYTES: u64 = 64 * 1024 * 1024;

/// Bytes available to the current user on the volume holding `path`.
///
/// `path` must exist. For a file, its parent directory's volume is used. macOS uses
/// `statfs` instead of `statvfs`, whose block counts are only 32 bits wide there.
pub fn available_bytes(path: &Path) -> io::Result<u64> {
    sys::available_bytes(path)
}

/// Space needed to protect `payload_bytes` of data with `files` files: ciphertext overhead
/// (about 48 bytes per 32 KiB chunk plus 68 bytes of header per file), one 4 KiB
/// allocation unit per file, then 5% plus 64 MiB margin. Source and ciphertext coexist
/// until cleanup, so this is the extra space needed.
///
/// Chunks are counted as `ceil(payload / 32 KiB) + files`, because every file can end in
/// a partial chunk. The allocation unit is added because a file fills whole clusters or
/// blocks on disk, so a tree of many small files takes far more space than its bytes.
/// Volumes with larger units (exFAT on big drives) and the vault's own folders (a few
/// small entries per cleartext folder) are left to the margin. The 5% is taken of the
/// on-disk size. Saturates at `u64::MAX`.
pub fn required_bytes_for_protect(payload_bytes: u64, files: u64) -> u64 {
    let chunks = payload_bytes.div_ceil(CHUNK_BYTES).saturating_add(files);
    let on_disk = payload_bytes
        .saturating_add(chunks.saturating_mul(CHUNK_OVERHEAD))
        .saturating_add(files.saturating_mul(HEADER_BYTES))
        .saturating_add(files.saturating_mul(ALLOCATION_UNIT_BYTES));
    on_disk.saturating_add(on_disk / 20).saturating_add(MARGIN_BYTES)
}
