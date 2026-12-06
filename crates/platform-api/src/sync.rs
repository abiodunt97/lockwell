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
//! services leave there. It reads names, links and settings, and never opens a file in the
//! folder. A service it doesn't know isn't found.
//!
//! * Every platform: the marker files of Dropbox, Syncthing, Resilio Sync, Nextcloud,
//!   ownCloud and Google Drive's mirrored My Drive.
//! * Windows: every sync root registered with the Cloud Files API
//!   (`CfGetSyncRootInfoByPath`), which is how OneDrive (every personal and work account,
//!   and SharePoint and Teams libraries synced through it), iCloud for Windows, Dropbox, Box
//!   and Nextcloud keep their folders. Also the OneDrive folders the environment names
//!   (`%OneDrive%` and its 2 relatives), Google Drive's drive (the volume labelled
//!   `Google Drive`, `G:` by default) and its mirror folder (`My Drive` in the profile),
//!   and the `iCloudDrive` folder. Paths compare after `canonicalize`, so 8.3 short names,
//!   `\\?\` forms and case don't matter.
//! * macOS: iCloud Drive (`~/Library/Mobile Documents`), the `~/Library/CloudStorage`
//!   folder every File Provider service uses, and `~/Desktop` and `~/Documents` when
//!   iCloud's "Desktop & Documents Folders" is on (see [`icloud_syncs_home_folder`]).
//! * Linux: the markers only.

use std::ffi::OsStr;
use std::path::{Path, PathBuf};

/// The name of the sync service that copies the folder `dir` (or a folder above it) to
/// other devices, or `None` when none is found.
pub fn sync_service(dir: &Path) -> Option<String> {
    #[cfg(windows)]
    if let Some(name) = windows::sync_root_provider(dir) {
        return Some(name);
    }
    #[cfg(windows)]
    if windows::on_google_drive_volume(dir) {
        return Some("Google Drive".into());
    }
    let home = home_folder();
    sync_service_with(dir, &env_roots(), home.as_deref(), &finder_setting)
}

/// [`sync_service`] without the Windows API calls, with the environment's sync folders,
/// the home folder and Finder's settings passed in, so tests can set them.
fn sync_service_with(
    dir: &Path,
    roots: &[(PathBuf, &'static str)],
    home: Option<&Path>,
    finder: &dyn Fn(&str) -> Option<bool>,
) -> Option<String> {
    if let Some(name) = by_environment(dir, roots) {
        return Some(name.to_string());
    }
    for folder in dir.ancestors() {
        if let Some(name) = by_marker(folder) {
            return Some(name.to_string());
        }
        if let Some(name) = by_location(folder, home) {
            return Some(name);
        }
        if let Some(home) = home
            && icloud_syncs_home_folder(folder, home, finder)
        {
            return Some("iCloud Drive".into());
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

/// The service whose root holds `dir`. Both sides are canonicalised when they exist (long
/// names, the `\\?\` form, links resolved), and also compared as given.
fn by_environment(dir: &Path, roots: &[(PathBuf, &'static str)]) -> Option<&'static str> {
    let canonical_dir = std::fs::canonicalize(dir).ok();
    roots
        .iter()
        .find(|(root, _)| {
            let canonical_root = std::fs::canonicalize(root).ok();
            within(dir, root) || matches!((&canonical_dir, &canonical_root), (Some(d), Some(r)) if within(d, r))
        })
        .map(|(_, name)| *name)
}

/// True when `dir` is `root` or inside it. Components compare without case on Windows.
fn within(dir: &Path, root: &Path) -> bool {
    let parts = |p: &Path| -> Vec<String> {
        p.components()
            .map(|c| {
                let text = c.as_os_str().to_string_lossy();
                if cfg!(windows) {
                    text.to_lowercase()
                } else {
                    text.into_owned()
                }
            })
            .collect()
    };
    let (dir, root) = (parts(dir), parts(root));
    !root.is_empty() && dir.len() >= root.len() && dir[..root.len()] == root[..]
}

/// Files and folders that sync services keep in the top folder they sync.
const MARKERS: [(&str, &str); 9] = [
    (".dropbox", "Dropbox"),
    (".dropbox.cache", "Dropbox"),
    (".stfolder", "Syncthing"),
    (".sync", "Resilio Sync"),
    (".owncloudsync.log", "Nextcloud or ownCloud"),
    (".nextcloudsync.log", "Nextcloud"),
    (".sync_journal.db", "Nextcloud or ownCloud"),
    // Google Drive for desktop's working folders in a mirrored My Drive.
    (".tmp.drivedownload", "Google Drive"),
    (".tmp.driveupload", "Google Drive"),
];

fn by_marker(folder: &Path) -> Option<&'static str> {
    // `symlink_metadata` only reads the folder's entry for the name: no file is opened, and a
    // link isn't followed.
    MARKERS.iter().find(|(marker, _)| std::fs::symlink_metadata(folder.join(marker)).is_ok()).map(|(_, name)| *name)
}

/// Folders a service is known by from where they are.
fn by_location(folder: &Path, home: Option<&Path>) -> Option<String> {
    let name = folder.file_name().and_then(OsStr::to_str)?;
    let parent = folder.parent().and_then(Path::file_name).and_then(OsStr::to_str);
    let grandparent = folder.parent().and_then(Path::parent).and_then(Path::file_name).and_then(OsStr::to_str);
    if cfg!(windows) && name.eq_ignore_ascii_case("iCloudDrive") {
        return Some("iCloud Drive".into());
    }
    // Google Drive for desktop mirrors My Drive into the profile folder by default. Backup
    // and Sync, its predecessor, used `Google Drive` there.
    if cfg!(windows)
        && (name.eq_ignore_ascii_case("My Drive") || name.eq_ignore_ascii_case("Google Drive"))
        && home.zip(folder.parent()).is_some_and(|(home, parent)| same_folder(parent, home))
    {
        return Some("Google Drive".into());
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

/// The same folder, as [`within`] compares, canonicalised when possible.
fn same_folder(a: &Path, b: &Path) -> bool {
    let canonical = |p: &Path| std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
    (within(a, b) && within(b, a)) || {
        let (a, b) = (canonical(a), canonical(b));
        within(&a, &b) && within(&b, &a)
    }
}

/// macOS: true when `folder` is `~/Desktop` or `~/Documents` and iCloud Drive's "Desktop &
/// Documents Folders" syncs it. That feature keeps both folders where they are, so nothing
/// in their path says iCloud. 3 signals count, any 1 is enough:
///
/// * Finder's settings `FXICloudDriveDesktop` and `FXICloudDriveDocuments`
///   (`defaults read com.apple.finder`), which macOS keeps for the switch in System
///   Settings. Every Mac has them: they're 0 while the feature is off.
/// * iCloud Drive's own folder (`~/Library/Mobile Documents/com~apple~CloudDocs`) holds a
///   link named `Desktop` or `Documents` back to the home folder's one, which is how the
///   feature shows them inside iCloud Drive. A real folder there isn't enough: turning the
///   feature off leaves the old files in iCloud Drive under those names.
/// * The home folder's entry is itself a link into iCloud Drive.
///
/// Elsewhere this is always false: nothing outside macOS keeps those settings or links.
fn icloud_syncs_home_folder(folder: &Path, home: &Path, finder: &dyn Fn(&str) -> Option<bool>) -> bool {
    if !cfg!(target_os = "macos") {
        return false;
    }
    let Some(name) = folder.file_name().and_then(OsStr::to_str) else { return false };
    let Some(name) = ["Desktop", "Documents"].into_iter().find(|n| n.eq_ignore_ascii_case(name)) else {
        return false;
    };
    if !folder.parent().is_some_and(|parent| same_folder(parent, home)) {
        return false;
    }
    if finder(&format!("FXICloudDrive{name}")) == Some(true) {
        return true;
    }
    let in_icloud = home.join("Library").join("Mobile Documents").join("com~apple~CloudDocs").join(name);
    if std::fs::symlink_metadata(&in_icloud).is_ok_and(|md| md.file_type().is_symlink()) {
        return true;
    }
    std::fs::read_link(folder).is_ok_and(|target| target.components().any(|c| c.as_os_str() == "Mobile Documents"))
}

/// The home folder, on macOS only (the iCloud check needs it). On Windows it's the profile
/// folder, for Google Drive's mirror.
fn home_folder() -> Option<PathBuf> {
    #[cfg(unix)]
    {
        if cfg!(target_os = "macos") {
            crate::unix::home_dir(&|key| std::env::var_os(key))
        } else {
            None
        }
    }
    #[cfg(windows)]
    {
        std::env::var_os("USERPROFILE").map(PathBuf::from).filter(|p| p.is_absolute())
    }
}

/// A boolean Finder setting, read with `/usr/bin/defaults` so it comes from the settings
/// daemon, not a file that may be out of date. `None` when it isn't set or can't be read.
#[cfg(target_os = "macos")]
fn finder_setting(key: &str) -> Option<bool> {
    let out = std::process::Command::new("/usr/bin/defaults")
        .args(["read", "com.apple.finder", key])
        .stdin(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    match String::from_utf8_lossy(&out.stdout).trim() {
        "1" | "true" | "YES" => Some(true),
        "0" | "false" | "NO" => Some(false),
        _ => None,
    }
}

#[cfg(not(target_os = "macos"))]
fn finder_setting(_key: &str) -> Option<bool> {
    None
}

/// The service a Cloud Files API provider name stands for. Providers register names such
/// as `OneDrive`, `iCloudDrive` or `Dropbox`. An unknown one is shown as it registered.
#[cfg(any(windows, test))]
fn provider_service(provider: &str) -> String {
    let provider = provider.trim();
    let lower = provider.to_lowercase();
    const KNOWN: [(&str, &str); 7] = [
        ("onedrive", "OneDrive"),
        ("sharepoint", "OneDrive"),
        ("icloud", "iCloud Drive"),
        ("dropbox", "Dropbox"),
        ("google", "Google Drive"),
        ("nextcloud", "Nextcloud"),
        ("owncloud", "ownCloud"),
    ];
    if let Some((_, name)) = KNOWN.iter().find(|(key, _)| lower.contains(key)) {
        return (*name).to_string();
    }
    if lower == "box" || lower.starts_with("box ") || lower.starts_with("box!") {
        return "Box".to_string();
    }
    if provider.is_empty() {
        "a cloud sync service".to_string()
    } else {
        provider.to_string()
    }
}

#[cfg(windows)]
mod windows {
    use std::ffi::c_void;
    use std::path::Path;

    use windows_sys::Win32::Storage::CloudFilters::{
        CF_SYNC_ROOT_INFO_PROVIDER, CF_SYNC_ROOT_PROVIDER_INFO, CfGetSyncRootInfoByPath,
    };
    use windows_sys::Win32::Storage::FileSystem::{GetVolumeInformationW, GetVolumePathNameW};

    use crate::win::to_wide;

    /// The service of the Cloud Files sync root that holds `dir`, if any. The API resolves
    /// the path itself, so short names and other spellings of a sync root are found too.
    pub(super) fn sync_root_provider(dir: &Path) -> Option<String> {
        let wide = to_wide(dir.as_os_str()).ok()?;
        let mut info = CF_SYNC_ROOT_PROVIDER_INFO::default();
        let mut returned = 0u32;
        // SAFETY: `wide` is NUL-terminated, `info` is a writable CF_SYNC_ROOT_PROVIDER_INFO
        // of the size passed, as CF_SYNC_ROOT_INFO_PROVIDER requires.
        let hr = unsafe {
            CfGetSyncRootInfoByPath(
                wide.as_ptr(),
                CF_SYNC_ROOT_INFO_PROVIDER,
                (&raw mut info).cast::<c_void>(),
                std::mem::size_of::<CF_SYNC_ROOT_PROVIDER_INFO>() as u32,
                &mut returned,
            )
        };
        if hr < 0 {
            return None;
        }
        let end = info.ProviderName.iter().position(|&c| c == 0).unwrap_or(info.ProviderName.len());
        Some(super::provider_service(&String::from_utf16_lossy(&info.ProviderName[..end])))
    }

    /// True when `dir` is on Google Drive for desktop's own drive, which it labels `Google
    /// Drive` (`G:` by default, with `My Drive` and `Shared drives` in it).
    pub(super) fn on_google_drive_volume(dir: &Path) -> bool {
        let Ok(wide) = to_wide(dir.as_os_str()) else { return false };
        let mut root = vec![0u16; 1024];
        // SAFETY: `wide` is NUL-terminated and `root` is writable for its full length.
        if unsafe { GetVolumePathNameW(wide.as_ptr(), root.as_mut_ptr(), root.len() as u32) } == 0 {
            return false;
        }
        if let Some(last) = root.last_mut() {
            *last = 0;
        }
        let mut label = [0u16; 261];
        // SAFETY: `root` holds a NUL-terminated volume root, `label` is writable for the
        // length passed, and every other output is optional and null.
        let ok = unsafe {
            GetVolumeInformationW(
                root.as_ptr(),
                label.as_mut_ptr(),
                label.len() as u32,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                0,
            )
        };
        if ok == 0 {
            return false;
        }
        let end = label.iter().position(|&c| c == 0).unwrap_or(label.len());
        String::from_utf16_lossy(&label[..end]).eq_ignore_ascii_case("Google Drive")
    }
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

    fn none(_: &str) -> Option<bool> {
        None
    }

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

        let mirror = tmp.path().join("Mirror");
        std::fs::create_dir_all(mirror.join(".tmp.drivedownload")).unwrap();
        assert_eq!(sync_service(&mirror.join("Taxes")).as_deref(), Some("Google Drive"));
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

    /// A sync root the environment names is found under any spelling that leads to it:
    /// another case on Windows, a trailing separator, or a link to it.
    #[test]
    fn environment_roots_compare_after_canonicalising() {
        let tmp = tempfile::tempdir().unwrap();
        let onedrive = tmp.path().join("OneDrive - Contoso");
        let inner = onedrive.join("Team").join("Plans");
        std::fs::create_dir_all(&inner).unwrap();
        let roots = vec![(onedrive.clone(), "OneDrive")];
        assert_eq!(sync_service_with(&inner, &roots, None, &none).as_deref(), Some("OneDrive"));
        assert_eq!(sync_service_with(&onedrive, &roots, None, &none).as_deref(), Some("OneDrive"));
        let sibling = tmp.path().join("OneDrive - Contoso2");
        std::fs::create_dir_all(&sibling).unwrap();
        assert_eq!(sync_service_with(&sibling, &roots, None, &none), None, "whole components only");
        #[cfg(unix)]
        {
            let link = tmp.path().join("od");
            std::os::unix::fs::symlink(&onedrive, &link).unwrap();
            assert_eq!(sync_service_with(&link.join("Team"), &roots, None, &none).as_deref(), Some("OneDrive"));
        }
        #[cfg(windows)]
        {
            let upper = PathBuf::from(inner.to_string_lossy().to_uppercase());
            assert_eq!(sync_service_with(&upper, &roots, None, &none).as_deref(), Some("OneDrive"));
        }
    }

    /// macOS: `~/Desktop` and `~/Documents` count as iCloud Drive when Finder's setting
    /// says the feature is on, or when iCloud Drive holds a link to them. A leftover real
    /// folder in iCloud Drive from when the feature was on doesn't count.
    #[cfg(target_os = "macos")]
    #[test]
    fn icloud_desktop_and_documents_are_found() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("someone");
        let (desktop, documents) = (home.join("Desktop"), home.join("Documents"));
        std::fs::create_dir_all(desktop.join("Taxes")).unwrap();
        std::fs::create_dir_all(documents.join("Work")).unwrap();
        let check =
            |dir: &Path, finder: &dyn Fn(&str) -> Option<bool>| sync_service_with(dir, &[], Some(&home), finder);
        let desktop_on = |key: &str| Some(key == "FXICloudDriveDesktop");
        assert_eq!(check(&desktop.join("Taxes"), &desktop_on).as_deref(), Some("iCloud Drive"));
        assert_eq!(check(&documents.join("Work"), &desktop_on), None);
        assert_eq!(check(&home, &desktop_on), None, "the home folder itself isn't synced");

        let icloud = home.join("Library").join("Mobile Documents").join("com~apple~CloudDocs");
        std::fs::create_dir_all(icloud.join("Desktop")).unwrap();
        assert_eq!(check(&desktop.join("Taxes"), &none), None, "a leftover folder from before isn't enough");
        std::os::unix::fs::symlink(&documents, icloud.join("Documents")).unwrap();
        assert_eq!(check(&documents.join("Work"), &none).as_deref(), Some("iCloud Drive"));
        let other = home.join("Projects");
        std::fs::create_dir_all(&other).unwrap();
        assert_eq!(check(&other, &|_| Some(true)), None);
    }

    /// Finder's settings are read through `defaults`. A setting that isn't there is `None`.
    #[cfg(target_os = "macos")]
    #[test]
    fn finder_settings_are_read_through_defaults() {
        assert_eq!(finder_setting("LockwellNoSuchSetting"), None);
        println!("FXICloudDriveDesktop here: {:?}", finder_setting("FXICloudDriveDesktop"));
    }

    #[test]
    fn cloud_files_providers_are_named() {
        assert_eq!(provider_service("OneDrive"), "OneDrive");
        assert_eq!(provider_service("Microsoft OneDrive"), "OneDrive");
        assert_eq!(provider_service("iCloudDrive"), "iCloud Drive");
        assert_eq!(provider_service("Dropbox"), "Dropbox");
        assert_eq!(provider_service("Box"), "Box");
        assert_eq!(provider_service("Nextcloud"), "Nextcloud");
        assert_eq!(provider_service("Some Sync"), "Some Sync");
        assert_eq!(provider_service(""), "a cloud sync service");
        assert_eq!(provider_service("Xbox Game Sync"), "Xbox Game Sync");
    }

    #[test]
    fn the_note_follows_the_writing_rules() {
        let note = sync_note("OneDrive");
        assert!(note.contains("OneDrive syncs"));
        assert!(!note.contains(';') && !note.contains('\u{2014}'));
    }
}
