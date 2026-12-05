//! Folders that a file sync service copies between devices (plan sections 7.2 and 9).
//!
//! Lockwell's claims keep 2 devices from unlocking 1 item at the same time only when both see
//! the same storage at the same moment, like a NAS share. A sync service gives every device
//! its own copy instead. A device that's offline takes the claim on its own copy, and the
//! service only finds out later, when both copies changed. Edits can then conflict, and the
//! service keeps both versions of some encrypted files. So Lockwell tells the user when an
//! item lives in such a folder.
//!
//! [`sync_service`] looks at the folder and every folder above it for what the common
//! services leave there: the OneDrive folders Windows names in the environment, the marker
//! files of Dropbox, Syncthing, Resilio Sync, Nextcloud and ownCloud, the iCloud Drive
//! folders, and the macOS `CloudStorage` folder that every File Provider service uses. It
//! only reads names and never opens a file. A service it doesn't know isn't found.

use std::ffi::OsStr;
use std::path::{Path, PathBuf};

/// The name of the sync service that copies the folder `dir` (or a folder above it) to
/// other devices, or `None` when none is found.
pub fn sync_service(dir: &Path) -> Option<String> {
    let roots = env_roots();
    for folder in dir.ancestors() {
        if let Some(name) = by_environment(folder, &roots) {
            return Some(name.to_string());
        }
        if let Some(name) = by_marker(folder) {
            return Some(name.to_string());
        }
        if let Some(name) = by_location(folder) {
            return Some(name);
        }
    }
    None
}

/// The sync folders the environment names: `%OneDrive%`, `%OneDriveConsumer%` and
/// `%OneDriveCommercial%` on Windows.
fn env_roots() -> Vec<(PathBuf, &'static str)> {
    if !cfg!(windows) {
        return Vec::new();
    }
    ["OneDrive", "OneDriveConsumer", "OneDriveCommercial"]
        .into_iter()
        .filter_map(std::env::var_os)
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
        .map(|path| (path, "OneDrive"))
        .collect()
}

fn by_environment(folder: &Path, roots: &[(PathBuf, &'static str)]) -> Option<&'static str> {
    roots.iter().find(|(root, _)| same_path(folder, root)).map(|(_, name)| *name)
}

/// Files and folders that sync services keep in the top folder they sync.
const MARKERS: [(&str, &str); 7] = [
    (".dropbox", "Dropbox"),
    (".dropbox.cache", "Dropbox"),
    (".stfolder", "Syncthing"),
    (".sync", "Resilio Sync"),
    (".owncloudsync.log", "Nextcloud or ownCloud"),
    (".nextcloudsync.log", "Nextcloud"),
    (".sync_journal.db", "Nextcloud or ownCloud"),
];

fn by_marker(folder: &Path) -> Option<&'static str> {
    // `symlink_metadata` only reads the folder's entry for the name: no file is opened, and a
    // link isn't followed.
    MARKERS.iter().find(|(marker, _)| std::fs::symlink_metadata(folder.join(marker)).is_ok()).map(|(_, name)| *name)
}

/// Folders a service is known by from where they are.
fn by_location(folder: &Path) -> Option<String> {
    let name = folder.file_name().and_then(OsStr::to_str)?;
    let parent = folder.parent().and_then(Path::file_name).and_then(OsStr::to_str);
    let grandparent = folder.parent().and_then(Path::parent).and_then(Path::file_name).and_then(OsStr::to_str);
    if cfg!(windows) && name.eq_ignore_ascii_case("iCloudDrive") {
        return Some("iCloud Drive".into());
    }
    if parent == Some("Mobile Documents") && grandparent == Some("Library") {
        return Some("iCloud Drive".into());
    }
    // macOS File Provider folders: ~/Library/CloudStorage/<Service>-<account>.
    if parent == Some("CloudStorage") && grandparent == Some("Library") {
        let service = name.split('-').next().filter(|service| !service.is_empty()).unwrap_or("a cloud service");
        return Some(match service {
            "GoogleDrive" => "Google Drive".to_string(),
            other => other.to_string(),
        });
    }
    None
}

/// Paths compare without case on Windows, and a trailing separator doesn't count.
fn same_path(a: &Path, b: &Path) -> bool {
    let key = |p: &Path| {
        let text = p.to_string_lossy();
        let text = text.trim_end_matches(['\\', '/']);
        if cfg!(windows) {
            text.to_lowercase()
        } else {
            text.to_string()
        }
    };
    key(a) == key(b)
}

/// The note shown when an item lives in a folder that `service` syncs.
pub fn sync_note(service: &str) -> String {
    format!(
        "This item is in a folder that {service} syncs to other devices. Unlock it on 1 device at a time, and let \
         {service} finish syncing before you unlock it on another device. Edits made on 2 devices before they sync \
         can conflict."
    )
}

/// The note shown when an item in a folder that `service` syncs was opened read-only.
pub fn sync_read_only_note(service: &str) -> String {
    format!(
        "This item is in a folder that {service} syncs to other devices, so it opened read-only: you can open and \
         copy its files, but not change them. That way 2 devices can't make conflicting changes. To edit it, \
         unlock it with editing allowed, or change \"Items in sync folders\" in Lockwell's settings."
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn markers_in_the_folder_or_above_are_found() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("Dropbox");
        let inner = root.join("Work").join("Taxes");
        std::fs::create_dir_all(&inner).unwrap();
        assert_eq!(sync_service(&inner), None);
        std::fs::write(root.join(".dropbox"), b"{}").unwrap();
        assert_eq!(sync_service(&inner).as_deref(), Some("Dropbox"));
        assert_eq!(sync_service(&root).as_deref(), Some("Dropbox"));

        let other = tmp.path().join("Shared");
        std::fs::create_dir_all(other.join(".stfolder")).unwrap();
        assert_eq!(sync_service(&other).as_deref(), Some("Syncthing"));
    }

    #[test]
    fn known_locations_are_found() {
        let cloud = Path::new("/Users/someone/Library/CloudStorage/GoogleDrive-someone@example.com/My Drive");
        assert_eq!(sync_service(cloud).as_deref(), Some("Google Drive"));
        let onedrive = Path::new("/Users/someone/Library/CloudStorage/OneDrive-Personal/Documents");
        assert_eq!(sync_service(onedrive).as_deref(), Some("OneDrive"));
        let icloud = Path::new("/Users/someone/Library/Mobile Documents/com~apple~CloudDocs/Notes");
        assert_eq!(sync_service(icloud).as_deref(), Some("iCloud Drive"));
    }

    #[test]
    fn the_note_follows_the_writing_rules() {
        let note = sync_note("OneDrive");
        assert!(note.contains("OneDrive syncs"));
        assert!(!note.contains(';') && !note.contains('\u{2014}'));
    }
}
