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
/// fills whole units, so each one can take up to this much more than its bytes. Also the
/// smallest unit [`required_bytes_for_tree`] assumes.
const ALLOCATION_UNIT_BYTES: u64 = 4096;
/// The largest allocation unit [`required_bytes_for_tree`] believes. exFAT uses 128 KiB on
/// most drives and FAT32 up to 32 KiB. A larger figure is more likely a server's guess (SMB
/// servers report what they like) than a real cluster.
const MAX_ALLOCATION_UNIT_BYTES: u64 = 1024 * 1024;
/// Allocation units a cleartext folder adds to a vault (Cryptomator format 8): a `.c9r`
/// folder holding a `dir.c9r` file where the folder's name goes, and the folder's own data
/// folder holding its `dirid.c9r` backup. Each takes at least 1 unit on FAT, exFAT and ext4.
const UNITS_PER_FOLDER: u64 = 4;
/// Fixed margin on top of everything else.
const MARGIN_BYTES: u64 = 64 * 1024 * 1024;

/// Bytes available to the current user on the volume holding `path`.
///
/// `path` must exist. For a file, its parent directory's volume is used. macOS uses
/// `statfs` instead of `statvfs`, whose block counts are only 32 bits wide there.
pub fn available_bytes(path: &Path) -> io::Result<u64> {
    sys::available_bytes(path)
}

/// The allocation unit (cluster or block size) of the volume that holds `path`, as the
/// OS reports it: `statfs` `f_bsize` on macOS, `statvfs` `f_frsize` on Linux,
/// `GetDiskFreeSpaceW` on the root of the volume (the folder it's mounted in, for one
/// mounted in a folder) on Windows. NFS (and Ceph on Linux) report a transfer or object size
/// there instead, often 1 MiB or more, which would make every small file count as that
/// much: there it's 4 KiB, the block of the file systems NFS servers use. `path` must exist.
pub fn allocation_unit(path: &Path) -> io::Result<u64> {
    Ok(sys::allocation_unit(path)?.unwrap_or(ALLOCATION_UNIT_BYTES))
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
/// small entries per cleartext folder) are left to the margin here.
/// [`required_bytes_for_tree`] counts both. The 5% is taken of the on-disk size. Saturates
/// at `u64::MAX`.
pub fn required_bytes_for_protect(payload_bytes: u64, files: u64) -> u64 {
    required_bytes_with_unit(payload_bytes, files, 0, ALLOCATION_UNIT_BYTES)
}

/// [`required_bytes_for_protect`] for a tree of `files` files and `dirs` folders protected
/// into the volume that holds `parent`, with that volume's own allocation unit: each file
/// can take up to 1 unit more than its bytes, and each folder takes
/// 4 units in the vault. A unit below 4 KiB counts as 4 KiB and one above 1 MiB as
/// 1 MiB. When the unit can't be read, 4 KiB.
pub fn required_bytes_for_tree(parent: &Path, payload_bytes: u64, files: u64, dirs: u64) -> u64 {
    let unit = allocation_unit(parent).unwrap_or(ALLOCATION_UNIT_BYTES);
    required_bytes_with_unit(payload_bytes, files, dirs, unit)
}

/// [`required_bytes_for_tree`] with the allocation unit given.
pub fn required_bytes_with_unit(payload_bytes: u64, files: u64, dirs: u64, unit: u64) -> u64 {
    let unit = unit.clamp(ALLOCATION_UNIT_BYTES, MAX_ALLOCATION_UNIT_BYTES);
    let chunks = payload_bytes.div_ceil(CHUNK_BYTES).saturating_add(files);
    let on_disk = payload_bytes
        .saturating_add(chunks.saturating_mul(CHUNK_OVERHEAD))
        .saturating_add(files.saturating_mul(HEADER_BYTES))
        .saturating_add(files.saturating_mul(unit))
        .saturating_add(dirs.saturating_mul(UNITS_PER_FOLDER).saturating_mul(unit));
    on_disk.saturating_add(on_disk / 20).saturating_add(MARGIN_BYTES)
}

/// The message for a refusal because `required` bytes are needed and only `available` are
/// free, for an `INSUFFICIENT_SPACE` error. `action` says what needs the space, as in
/// "protecting this folder". Sizes are rounded so the need never reads smaller, and the free
/// space never larger, than it is. It says how much to free up and what the estimate counts,
/// the fixed margin included, so a small item that's refused isn't a puzzle:
///
/// "not enough free space: protecting this folder needs about 66.6 MiB here and 63.8 MiB is
/// free, so free up at least 2.8 MiB. The estimate is the data, the encryption overhead and
/// the space each file and folder takes on this drive, plus 5% and a fixed 64 MiB margin so
/// the drive never fills up completely"
pub fn shortfall_message(action: &str, required: u64, available: u64) -> String {
    let short = required.saturating_sub(available).max(1);
    format!(
        "not enough free space: {action} needs about {} here and {} is free, so free up at least {}. The estimate is \
         the data, the encryption overhead and the space each file and folder takes on this drive, plus 5% and a fixed \
         {} margin so the drive never fills up completely",
        format_size(required, Round::Up),
        format_size(available, Round::Down),
        format_size(short, Round::Up),
        format_size(MARGIN_BYTES, Round::Down),
    )
}

/// Which way [`format_size`] rounds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Round {
    Up,
    Down,
}

/// A size for people, in the units the desktop app shows: whole bytes below 1 KiB, then KiB,
/// MiB, GiB, TiB with at most 1 decimal ("512 B", "1.5 KiB", "64 MiB", "2.3 GiB"), rounded
/// the way `round` says.
pub fn format_size(bytes: u64, round: Round) -> String {
    const UNITS: [&str; 7] = ["B", "KiB", "MiB", "GiB", "TiB", "PiB", "EiB"];
    let mut unit = 0;
    while unit + 1 < UNITS.len() && bytes >= 1u64 << (10 * (unit + 1)) {
        unit += 1;
    }
    if unit == 0 {
        return format!("{bytes} B");
    }
    loop {
        let scale = 1u128 << (10 * unit);
        let tenths = u128::from(bytes) * 10;
        let tenths = match round {
            Round::Up => tenths.div_ceil(scale),
            Round::Down => tenths / scale,
        };
        // Rounding up can reach the next unit: 1023.99 KiB reads "1 MiB", not "1024 KiB".
        if tenths >= 10_240 && unit + 1 < UNITS.len() {
            unit += 1;
            continue;
        }
        return if tenths % 10 == 0 {
            format!("{} {}", tenths / 10, UNITS[unit])
        } else {
            format!("{}.{} {}", tenths / 10, tenths % 10, UNITS[unit])
        };
    }
}
