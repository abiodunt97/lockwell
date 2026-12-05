//! Whether a path lives on local, network or removable storage (plan sections 7.1 and 9).
//!
//! * Windows: UNC paths are network. Drive paths use `GetDriveTypeW` on the volume root
//!   from `GetVolumePathNameW`, so folder mount points report their own volume.
//! * Linux: the file system type of the deepest matching entry in `/proc/self/mountinfo`.
//! * macOS: `statfs` (`f_fstypename`, `MNT_LOCAL`) of the nearest existing ancestor.
//!
//! The answer drives messages and timeouts only. It is never a security decision, and
//! the storage capability probe still decides what is supported.

use std::path::Path;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum StorageKind {
    Local,
    Network,
    Removable,
    Unknown,
}

/// Storage kind of `path`. `Unknown` when it can't be determined.
pub fn storage_kind(path: &Path) -> StorageKind {
    platform::storage_kind(path)
}

/// File system types reported by Linux for network storage.
pub const LINUX_NETWORK_FS_TYPES: &[&str] = &[
    "cifs",
    "smb3",
    "smbfs",
    "nfs",
    "nfs4",
    "9p",
    "afs",
    "ceph",
    "glusterfs",
    "lustre",
    "gpfs",
    "beegfs",
    "ncpfs",
    "davfs",
    "fuse.sshfs",
    "fuse.rclone",
    "fuse.gvfsd-fuse",
    "fuse.glusterfs",
    "fuse.cephfs",
    "fuse.s3fs",
    "fuse.davfs2",
];

const LINUX_LOCAL_FS_TYPES: &[&str] = &[
    "ext2", "ext3", "ext4", "xfs", "btrfs", "zfs", "f2fs", "jfs", "reiserfs", "bcachefs", "nilfs2", "tmpfs", "ramfs",
    "overlay", "ntfs", "ntfs3", "fuseblk", "vfat", "exfat", "msdos", "hfsplus", "apfs",
];

const LINUX_REMOVABLE_FS_TYPES: &[&str] = &["iso9660", "udf"];

/// One entry of `/proc/self/mountinfo`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MountInfoEntry {
    /// Mount point with octal escapes (`\040` and friends) decoded.
    pub mount_point: String,
    pub fstype: String,
}

/// Parse `/proc/self/mountinfo`. Malformed lines are skipped.
///
/// Format: `id parent major:minor root mount_point options [optional...] - fstype source super_options`.
pub fn parse_mountinfo(text: &str) -> Vec<MountInfoEntry> {
    let mut entries = Vec::new();
    for line in text.lines() {
        let fields: Vec<&str> = line.split(' ').collect();
        if fields.len() < 7 {
            continue;
        }
        let Some(sep) = fields.iter().skip(6).position(|f| *f == "-").map(|i| i + 6) else {
            continue;
        };
        let Some(fstype) = fields.get(sep + 1) else {
            continue;
        };
        entries.push(MountInfoEntry { mount_point: unescape_octal(fields[4]), fstype: unescape_octal(fstype) });
    }
    entries
}

/// Decode the `\ooo` escapes the kernel uses for space, tab, newline and backslash.
fn unescape_octal(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 3 < bytes.len() && bytes[i + 1..i + 4].iter().all(|b| (b'0'..=b'7').contains(b)) {
            let v = (bytes[i + 1] - b'0') as u32 * 64 + (bytes[i + 2] - b'0') as u32 * 8 + (bytes[i + 3] - b'0') as u32;
            if v <= 0xff {
                out.push(v as u8);
                i += 4;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// True when the absolute Unix path `path` is `mount` or inside it.
fn unix_path_within(path: &str, mount: &str) -> bool {
    let mount = mount.trim_end_matches('/');
    if mount.is_empty() {
        return path.starts_with('/');
    }
    path == mount || (path.starts_with(mount) && path[mount.len()..].starts_with('/'))
}

/// Kind of a Linux mount from its file system type and mount point.
pub fn classify_linux_mount(fstype: &str, mount_point: &str) -> StorageKind {
    if LINUX_NETWORK_FS_TYPES.contains(&fstype) {
        return StorageKind::Network;
    }
    if LINUX_REMOVABLE_FS_TYPES.contains(&fstype) {
        return StorageKind::Removable;
    }
    if LINUX_LOCAL_FS_TYPES.contains(&fstype) {
        let removable_root = unix_path_within(mount_point, "/media") || unix_path_within(mount_point, "/run/media");
        return if removable_root {
            StorageKind::Removable
        } else {
            StorageKind::Local
        };
    }
    StorageKind::Unknown
}

/// Kind of the absolute path `abs_path` given the text of `/proc/self/mountinfo`. The
/// deepest mount point containing the path wins. For equal mount points the later entry
/// wins, because it is mounted on top.
pub fn storage_kind_from_mountinfo(mountinfo: &str, abs_path: &str) -> StorageKind {
    let mut best: Option<MountInfoEntry> = None;
    for entry in parse_mountinfo(mountinfo) {
        if !unix_path_within(abs_path, &entry.mount_point) {
            continue;
        }
        let deeper = best
            .as_ref()
            .is_none_or(|b| entry.mount_point.trim_end_matches('/').len() >= b.mount_point.trim_end_matches('/').len());
        if deeper {
            best = Some(entry);
        }
    }
    best.map_or(StorageKind::Unknown, |e| classify_linux_mount(&e.fstype, &e.mount_point))
}

/// Kind of a macOS mount from `f_fstypename`, the `MNT_LOCAL` flag and `f_mntonname`.
pub fn classify_macos_mount(fstype: &str, local_flag: bool, mount_on: &str) -> StorageKind {
    const NETWORK: &[&str] = &["smbfs", "nfs", "afpfs", "webdav", "cifs", "ftp"];
    const REMOVABLE: &[&str] = &["msdos", "exfat", "udf", "cd9660"];
    if NETWORK.contains(&fstype) || !local_flag {
        return StorageKind::Network;
    }
    if REMOVABLE.contains(&fstype) && (mount_on.starts_with("/Volumes/") || matches!(fstype, "udf" | "cd9660")) {
        return StorageKind::Removable;
    }
    if matches!(fstype, "apfs" | "hfs") {
        return StorageKind::Local;
    }
    StorageKind::Unknown
}

/// Parsed `/proc/self/mountinfo`, read with a size bound. `None` when unreadable.
#[cfg(all(unix, not(target_os = "macos")))]
pub(crate) fn read_mountinfo() -> Option<Vec<MountInfoEntry>> {
    read_mountinfo_text().map(|t| parse_mountinfo(&t))
}

#[cfg(all(unix, not(target_os = "macos")))]
fn read_mountinfo_text() -> Option<String> {
    use std::io::Read;
    let file = std::fs::File::open("/proc/self/mountinfo").ok()?;
    let mut bytes = Vec::new();
    file.take(16 * 1024 * 1024).read_to_end(&mut bytes).ok()?;
    Some(String::from_utf8_lossy(&bytes).into_owned())
}

/// Mount point (`f_mntonname`) of the file system holding `path`, which must exist.
#[cfg(target_os = "macos")]
pub(crate) fn mount_point_of(path: &Path) -> Option<std::path::PathBuf> {
    platform::statfs(path).map(|s| std::path::PathBuf::from(platform::c_chars(&s.f_mntonname)))
}

#[cfg(windows)]
mod platform {
    use std::path::{Component, Path, Prefix};

    use windows_sys::Win32::Storage::FileSystem::{GetDriveTypeW, GetVolumePathNameW};
    use windows_sys::Win32::System::WindowsProgramming::{
        DRIVE_CDROM, DRIVE_FIXED, DRIVE_RAMDISK, DRIVE_REMOTE, DRIVE_REMOVABLE,
    };

    use super::StorageKind;
    use crate::win::{to_wide, wide_str};

    pub(super) fn storage_kind(path: &Path) -> StorageKind {
        let Ok(abs) = std::path::absolute(path) else {
            return StorageKind::Unknown;
        };
        let letter = match abs.components().next() {
            Some(Component::Prefix(p)) => match p.kind() {
                Prefix::UNC(..) | Prefix::VerbatimUNC(..) => return StorageKind::Network,
                Prefix::Disk(d) | Prefix::VerbatimDisk(d) => d as char,
                _ => return StorageKind::Unknown,
            },
            _ => return StorageKind::Unknown,
        };
        let root = volume_root(&abs).unwrap_or_else(|| wide_str(&format!("{letter}:\\")));
        // SAFETY: `root` is a NUL-terminated root path such as `C:\`.
        match unsafe { GetDriveTypeW(root.as_ptr()) } {
            DRIVE_REMOTE => StorageKind::Network,
            DRIVE_FIXED | DRIVE_RAMDISK => StorageKind::Local,
            DRIVE_REMOVABLE | DRIVE_CDROM => StorageKind::Removable,
            _ => StorageKind::Unknown,
        }
    }

    /// NUL-terminated volume root (with trailing backslash) that holds `abs`.
    fn volume_root(abs: &Path) -> Option<Vec<u16>> {
        let wide = to_wide(abs.as_os_str()).ok()?;
        let mut buf = vec![0u16; 32768];
        // SAFETY: `wide` is NUL-terminated and `buf` is writable for its full length.
        let ok = unsafe { GetVolumePathNameW(wide.as_ptr(), buf.as_mut_ptr(), buf.len() as u32) };
        if ok == 0 {
            return None;
        }
        let len = buf.iter().position(|c| *c == 0)?;
        buf.truncate(len + 1);
        Some(buf)
    }
}

#[cfg(all(unix, not(target_os = "macos")))]
mod platform {
    use std::path::Path;

    use super::StorageKind;

    pub(super) fn storage_kind(path: &Path) -> StorageKind {
        let Ok(abs) = std::path::absolute(path) else {
            return StorageKind::Unknown;
        };
        match super::read_mountinfo_text() {
            Some(text) => super::storage_kind_from_mountinfo(&text, &abs.to_string_lossy()),
            None => StorageKind::Unknown,
        }
    }
}

#[cfg(target_os = "macos")]
mod platform {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use std::path::Path;

    use super::StorageKind;

    /// `statfs` of `path`. `None` on error.
    pub(super) fn statfs(path: &Path) -> Option<libc::statfs> {
        let c = CString::new(path.as_os_str().as_bytes()).ok()?;
        // SAFETY: `statfs` is a C struct of integers and byte arrays, valid when zeroed.
        let mut buf: libc::statfs = unsafe { std::mem::zeroed() };
        // SAFETY: `c` is NUL-terminated and `buf` is a writable statfs.
        let rc = unsafe { libc::statfs(c.as_ptr(), &mut buf) };
        if rc == 0 { Some(buf) } else { None }
    }

    /// Text from a NUL-terminated `c_char` array, without reading past its end.
    pub(super) fn c_chars(chars: &[libc::c_char]) -> String {
        let bytes: Vec<u8> = chars.iter().take_while(|c| **c != 0).map(|c| *c as u8).collect();
        String::from_utf8_lossy(&bytes).into_owned()
    }

    pub(super) fn storage_kind(path: &Path) -> StorageKind {
        let Ok(abs) = std::path::absolute(path) else {
            return StorageKind::Unknown;
        };
        let mut probe: Option<&Path> = Some(&abs);
        while let Some(p) = probe {
            if let Some(s) = statfs(p) {
                let local = s.f_flags & (libc::MNT_LOCAL as u32) != 0;
                return super::classify_macos_mount(&c_chars(&s.f_fstypename), local, &c_chars(&s.f_mntonname));
            }
            probe = p.parent();
        }
        StorageKind::Unknown
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = "\
22 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw
25 22 0:22 / /proc rw,nosuid shared:12 - proc proc rw
40 22 0:35 / /mnt/nas rw,relatime shared:20 - cifs //nas/share rw,vers=3.1.1
41 22 0:36 / /mnt/nas\\040backup rw,relatime shared:21 - nfs4 nas:/backup rw
42 22 8:17 / /media/alice/USB rw,relatime shared:22 - vfat /dev/sdb1 rw
43 22 8:33 / /run/media/alice/Disk rw shared:23 - exfat /dev/sdc1 rw
44 22 0:40 / /home/alice/remote rw,nosuid shared:24 master:3 - fuse.sshfs alice@host: rw
45 22 0:41 / /srv/odd rw - weirdfs none rw
46 40 0:42 / /mnt/nas/inner rw shared:25 - ext4 /dev/sdd1 rw
47 22 0:43 / /mnt/stack rw - ext4 /dev/sde1 rw
48 22 0:44 / /mnt/stack rw - cifs //other/share rw
bad line
";

    #[test]
    fn mountinfo_parsing() {
        let entries = parse_mountinfo(SAMPLE);
        assert_eq!(entries.len(), 11);
        assert_eq!(entries[3].mount_point, "/mnt/nas backup");
        assert_eq!(entries[3].fstype, "nfs4");
        assert_eq!(entries[6].fstype, "fuse.sshfs");
    }

    #[test]
    fn mountinfo_classification() {
        let k = |p: &str| storage_kind_from_mountinfo(SAMPLE, p);
        assert_eq!(k("/home/alice/Documents"), StorageKind::Local);
        assert_eq!(k("/"), StorageKind::Local);
        assert_eq!(k("/mnt/nas"), StorageKind::Network);
        assert_eq!(k("/mnt/nas/Shared/Personal"), StorageKind::Network);
        assert_eq!(k("/mnt/nas backup/x"), StorageKind::Network);
        assert_eq!(k("/mnt/nasx/y"), StorageKind::Local, "prefix must match whole components");
        assert_eq!(k("/mnt/nas/inner/x"), StorageKind::Local, "deepest mount wins");
        assert_eq!(k("/mnt/stack/x"), StorageKind::Network, "later mount on the same point wins");
        assert_eq!(k("/media/alice/USB/Photos"), StorageKind::Removable);
        assert_eq!(k("/run/media/alice/Disk/x"), StorageKind::Removable);
        assert_eq!(k("/home/alice/remote/x"), StorageKind::Network);
        assert_eq!(k("/srv/odd/x"), StorageKind::Unknown);
        assert_eq!(storage_kind_from_mountinfo("", "/x"), StorageKind::Unknown);
    }

    #[test]
    fn octal_unescape() {
        assert_eq!(unescape_octal("a\\040b\\011c\\134d"), "a b\tc\\d");
        assert_eq!(unescape_octal("trailing\\04"), "trailing\\04");
        assert_eq!(unescape_octal("\\999"), "\\999");
    }

    #[test]
    fn macos_classification() {
        assert_eq!(classify_macos_mount("smbfs", false, "/Volumes/Shared"), StorageKind::Network);
        assert_eq!(classify_macos_mount("nfs", false, "/Volumes/x"), StorageKind::Network);
        assert_eq!(classify_macos_mount("afpfs", false, "/Volumes/x"), StorageKind::Network);
        assert_eq!(classify_macos_mount("apfs", true, "/"), StorageKind::Local);
        assert_eq!(classify_macos_mount("apfs", true, "/System/Volumes/Data"), StorageKind::Local);
        assert_eq!(classify_macos_mount("msdos", true, "/Volumes/USB"), StorageKind::Removable);
        assert_eq!(classify_macos_mount("exfat", true, "/Volumes/Card"), StorageKind::Removable);
        assert_eq!(classify_macos_mount("somefs", false, "/Volumes/x"), StorageKind::Network);
        assert_eq!(classify_macos_mount("somefs", true, "/x"), StorageKind::Unknown);
    }

    #[test]
    fn temp_dir_is_local() {
        let tmp = tempfile::tempdir().unwrap();
        assert_eq!(storage_kind(tmp.path()), StorageKind::Local);
        assert_eq!(storage_kind(&tmp.path().join("not").join("there")), StorageKind::Local);
    }

    #[cfg(windows)]
    #[test]
    fn unc_is_network_without_io() {
        assert_eq!(storage_kind(Path::new(r"\\nas.invalid\share\Personal")), StorageKind::Network);
        assert_eq!(storage_kind(Path::new(r"\\?\UNC\nas.invalid\share\x")), StorageKind::Network);
        assert_eq!(storage_kind(Path::new(r"\\.\PhysicalDrive0")), StorageKind::Unknown);
    }
}
