//! Drive roots, share roots and system locations that can't be protected
//! (plan section 6.2 step 1).
//!
//! Paths are made absolute with `std::path::absolute`, which never resolves links. On
//! Windows the comparison ignores case, 8.3 short names are expanded first, and admin
//! shares such as `\\host\c$` are compared as the drive they expose. On macOS the
//! comparison ignores case too, because the default volume format does. A path with a
//! `..` part that can't be removed without resolving links counts as a system location,
//! so the check fails closed. So does a Windows path with a `:` after its prefix (an NTFS
//! stream name such as `C:\Windows::$INDEX_ALLOCATION`, which opens `C:\Windows`).
//!
//! | Platform | Exact matches | Whole subtrees |
//! | --- | --- | --- |
//! | Windows | `C:\Users` (the profiles folder), every profile root in it (this user's, other users', `Public`, `Default`), the shell known folders (Desktop, Documents, Downloads, Music, Pictures, Videos, Favorites, Contacts, Links, Saved Games, Searches, 3D Objects, Camera Roll, Screenshots, the Public folders), `AppData` with Roaming, Local and LocalLow, and the OneDrive roots (`%OneDrive%`, `%OneDriveConsumer%`, `%OneDriveCommercial%`) | `%SystemRoot%`, `%ProgramFiles%`, `%ProgramFiles(x86)%`, `%ProgramData%`, `$Recycle.Bin` and `System Volume Information` on any drive |
//! | macOS | `/`, `/Volumes`, `/Users`, the home folder | `/System`, `/Library`, `/Applications`, `/usr`, `/bin`, `/sbin`, `/private`, `/dev`, `/cores` |
//! | Linux | `/`, `/home`, the home folder | `/bin`, `/boot`, `/dev`, `/etc`, `/lib`, `/lib32`, `/lib64`, `/libx32`, `/opt`, `/proc`, `/root`, `/run`, `/sbin`, `/snap`, `/sys`, `/usr`, `/var` |
//!
//! Every [`AppDirs`] location is refused too, with everything inside it and every folder
//! that contains it. On Linux, items below a removable volume in `/run/media/<user>/<volume>`
//! and items inside the home folder are allowed even when the home folder is under `/var`.
//!
//! An exact match refuses the folder itself, not its contents: `Documents\Personal` can be
//! protected, `Documents` can't. On Windows it also refuses every folder that contains it:
//! with Documents moved to `D:\Sam\Documents`, `D:\Sam` can't be protected. Files inside
//! OneDrive are cloud placeholders (reparse points), which the storage scanner refuses before
//! anything changes.
//!
//! Windows has many spellings of 1 folder (a `subst` drive, a junction, a share of this
//! computer such as `\\localhost\data`), so there the rules also check where the path really
//! leads, and compare folders by their identity (volume and file index), not only by name.
//!
//! Drive roots are checked separately by [`is_drive_root`]: Windows drive roots, UNC share
//! roots (`\\server\share`) and volume GUID roots, Unix `/` and mount points.

use std::path::{Component, Path, PathBuf};

use lockwell_core::{ErrorCode, LwError, LwResult};

use crate::appdirs::AppDirs;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RootKind {
    /// `C:` style drive, verbatim or not.
    #[cfg(windows)]
    Disk,
    /// `\\server\share`, verbatim or not.
    #[cfg(windows)]
    Unc,
    /// `\\.\` device namespace.
    #[cfg(windows)]
    Device,
    /// `\\?\` paths that aren't a disk or UNC, for example volume GUID paths.
    #[cfg(windows)]
    Verbatim,
    /// Unix `/`.
    #[cfg(unix)]
    Unix,
}

/// A path split into comparable parts, case folded where the platform ignores case.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PathKey {
    pub(crate) kind: RootKind,
    pub(crate) root: String,
    pub(crate) parts: Vec<String>,
}

impl PathKey {
    /// Key for `path` after making it absolute without resolving links.
    pub(crate) fn of(path: &Path) -> Option<PathKey> {
        let abs = std::path::absolute(path).ok()?;
        #[cfg(windows)]
        let abs = crate::win::expand_short_names(&abs).unwrap_or(abs);
        Self::from_absolute(&abs)
    }

    /// True when `self` is `base` or inside it.
    pub(crate) fn is_within(&self, base: &PathKey) -> bool {
        self.kind == base.kind
            && self.root == base.root
            && self.parts.len() >= base.parts.len()
            && self.parts[..base.parts.len()] == base.parts[..]
    }

    #[cfg(windows)]
    pub(crate) fn from_absolute(abs: &Path) -> Option<PathKey> {
        use std::path::Prefix;

        let fold = |s: &std::ffi::OsStr| s.to_str().map(str::to_lowercase);
        let mut comps = abs.components();
        let Some(Component::Prefix(prefix)) = comps.next() else {
            return None;
        };
        let (kind, root) = match prefix.kind() {
            Prefix::Disk(d) | Prefix::VerbatimDisk(d) => {
                (RootKind::Disk, format!("{}:", (d as char).to_ascii_lowercase()))
            }
            Prefix::UNC(server, share) | Prefix::VerbatimUNC(server, share) => {
                (RootKind::Unc, format!("\\\\{}\\{}", fold(server)?, fold(share)?))
            }
            Prefix::DeviceNS(name) => (RootKind::Device, format!("\\\\.\\{}", fold(name)?)),
            Prefix::Verbatim(name) => (RootKind::Verbatim, format!("\\\\?\\{}", fold(name)?)),
        };
        let mut parts = Vec::new();
        for c in comps {
            match c {
                Component::RootDir | Component::CurDir => {}
                Component::Normal(n) => {
                    let s = n.to_str()?;
                    // `..` and `.` survive only in verbatim paths. A `:` names an NTFS
                    // stream: `C:\Windows::$INDEX_ALLOCATION` is C:\Windows itself.
                    if s == ".." || s == "." || s.contains(':') {
                        return None;
                    }
                    parts.push(s.to_lowercase());
                }
                Component::ParentDir | Component::Prefix(_) => return None,
            }
        }
        Some(PathKey { kind, root, parts })
    }

    #[cfg(unix)]
    pub(crate) fn from_absolute(abs: &Path) -> Option<PathKey> {
        let mut parts = Vec::new();
        for c in abs.components() {
            match c {
                Component::RootDir | Component::CurDir => {}
                Component::Normal(n) => parts.push(fold_unix(&n.to_string_lossy())),
                // `absolute` keeps `..` on Unix. Removing it needs link resolution: fail closed.
                Component::ParentDir | Component::Prefix(_) => return None,
            }
        }
        Some(PathKey { kind: RootKind::Unix, root: "/".to_owned(), parts })
    }
}

#[cfg(target_os = "macos")]
fn fold_unix(s: &str) -> String {
    s.to_lowercase()
}

#[cfg(all(unix, not(target_os = "macos")))]
fn fold_unix(s: &str) -> String {
    s.to_owned()
}

/// True for a drive root, a UNC share root, a volume root, Unix `/` or a Unix mount point.
pub fn is_drive_root(path: &Path) -> bool {
    match PathKey::of(path) {
        Some(key) => key.parts.is_empty() || platform::is_mount_root(path, &key),
        None => false,
    }
}

/// True when `path` is a system location or one of Lockwell's own locations. Uses
/// [`AppDirs::resolve`]. If that fails, only the system rules apply.
pub fn is_system_location(path: &Path) -> bool {
    let dirs = AppDirs::resolve().ok();
    is_system_location_with(path, dirs.as_ref())
}

/// [`is_system_location`] with explicit app directories.
pub fn is_system_location_with(path: &Path, app_dirs: Option<&AppDirs>) -> bool {
    let Some(key) = PathKey::of(path) else {
        return true;
    };
    if platform::is_static_system(&key) {
        return true;
    }
    if let Some(dirs) = app_dirs {
        // On Windows also where the path really leads, so a `subst` drive doesn't hide them.
        #[cfg(windows)]
        let real = platform::real_key(&key);
        #[cfg(not(windows))]
        let real: Option<PathKey> = None;
        let forms = || std::iter::once(&key).chain(&real);
        for loc in dirs.all_locations() {
            match PathKey::of(loc) {
                Some(owned) if forms().any(|key| key.is_within(&owned) || owned.is_within(key)) => return true,
                Some(_) => {}
                None => return true,
            }
        }
    }
    false
}

/// `Ok(())` when `path` may be selected for protection as far as location goes.
/// `PATH_UNSAFE` when the path can't be checked, `INVALID_SELECTION` for drive roots, share
/// roots, mount points, system locations and Lockwell's own locations.
pub fn check_selectable(path: &Path) -> LwResult<()> {
    if PathKey::of(path).is_none() {
        return Err(LwError::new(
            ErrorCode::PathUnsafe,
            "the path can't be checked safely. It has relative parts or characters that can't be compared.",
        ));
    }
    if is_drive_root(path) {
        return Err(LwError::new(ErrorCode::InvalidSelection, "drive, share and volume roots can't be protected"));
    }
    if is_system_location(path) {
        return Err(LwError::new(
            ErrorCode::InvalidSelection,
            "system folders, profile roots, known folders such as Documents and Lockwell's own folders can't be protected",
        ));
    }
    Ok(())
}

/// The path to use for a selection, with every Windows 8.3 short name (`PERSON~1.LWF`,
/// `LOCKWE~1`) replaced by its long name, so the name checks see the real names: the
/// launcher and reserved names, and the name a protected item is stored under.
///
/// * Windows: `GetLongPathNameW`, which needs to list each folder on the way. When it fails
///   and no part of the path has a `~` (Windows only makes short names with one), the path
///   is kept as it is: a share may not let this account list its top folder. Otherwise the
///   failure gives `PATH_UNSAFE`, and so does a part that still has the shape of a short
///   name after the expansion (rename it).
/// * Elsewhere: the path unchanged.
pub fn long_selection_path(path: &Path) -> LwResult<PathBuf> {
    #[cfg(windows)]
    {
        let names = |p: &Path| -> Vec<String> {
            p.components()
                .filter_map(|c| match c {
                    Component::Normal(name) => Some(name.to_string_lossy().into_owned()),
                    _ => None,
                })
                .collect()
        };
        let unsafe_path =
            |message: &str| Err(LwError::new(ErrorCode::PathUnsafe, format!("{}: {message}", path.display())));
        match crate::win::long_path_name(path) {
            Some(long) => {
                if names(&long).iter().any(|name| looks_like_short_name(name)) {
                    return unsafe_path(
                        "a folder or file on the way has a name shaped like a short (8.3) name. Rename it first",
                    );
                }
                Ok(long)
            }
            None if names(path).iter().any(|name| name.contains('~')) => {
                unsafe_path("the path uses a short (8.3) name that couldn't be expanded to its long name")
            }
            None => Ok(path.to_path_buf()),
        }
    }
    #[cfg(not(windows))]
    {
        Ok(path.to_path_buf())
    }
}

/// True when `name` has the shape of a Windows 8.3 short name: up to 8 characters with a
/// `~` and letters or digits after it (Windows uses digits, Samba's mangled names letters
/// too), an extension of up to 3, and no lowercase letters.
#[cfg(any(windows, test))]
pub(crate) fn looks_like_short_name(name: &str) -> bool {
    let (base, ext) = match name.rsplit_once('.') {
        Some((base, ext)) => (base, Some(ext)),
        None => (name, None),
    };
    let Some((stem, number)) = base.rsplit_once('~') else { return false };
    let plain = |s: &str| !s.chars().any(|c| c.is_lowercase() || c == ' ' || c == '.');
    base.chars().count() <= 8
        && !stem.is_empty()
        && !number.is_empty()
        && number.chars().all(|c| c.is_ascii_alphanumeric())
        && plain(base)
        && ext.is_none_or(|ext| !ext.is_empty() && ext.chars().count() <= 3 && plain(ext))
}

/// Linux rule table on folded parts. `home` is the home folder's parts.
#[cfg(any(all(unix, not(target_os = "macos")), test))]
pub(crate) fn linux_is_system(parts: &[String], home: Option<&[String]>) -> bool {
    const SUBTREES: &[&str] = &[
        "bin", "boot", "dev", "etc", "lib", "lib32", "lib64", "libx32", "opt", "proc", "root", "run", "sbin", "snap",
        "sys", "usr", "var",
    ];
    if parts.is_empty() || parts == ["home"] {
        return true;
    }
    if let Some(home) = home.filter(|h| !h.is_empty()) {
        if parts == home {
            return true;
        }
        if parts.starts_with(home) {
            return false;
        }
    }
    // Items below a removable volume root: /run/media/<user>/<volume>/<item>...
    if parts.len() >= 5 && parts[0] == "run" && parts[1] == "media" {
        return false;
    }
    SUBTREES.contains(&parts[0].as_str())
}

/// macOS rule table on folded (lowercase) parts. `home` is the home folder's parts.
#[cfg(any(target_os = "macos", test))]
pub(crate) fn macos_is_system(parts: &[String], home: Option<&[String]>) -> bool {
    const SUBTREES: &[&str] = &["system", "library", "applications", "usr", "bin", "sbin", "private", "dev", "cores"];
    if parts.is_empty() || parts == ["volumes"] || parts == ["users"] {
        return true;
    }
    if let Some(home) = home.filter(|h| !h.is_empty()) {
        if parts == home {
            return true;
        }
        if parts.starts_with(home) {
            return false;
        }
    }
    SUBTREES.contains(&parts[0].as_str())
}

#[cfg(windows)]
mod platform {
    use std::path::{Path, PathBuf};

    use windows_sys::Win32::UI::Shell::{
        FOLDERID_CameraRoll, FOLDERID_Contacts, FOLDERID_Desktop, FOLDERID_Documents, FOLDERID_Downloads,
        FOLDERID_Favorites, FOLDERID_Links, FOLDERID_LocalAppData, FOLDERID_LocalAppDataLow, FOLDERID_Music,
        FOLDERID_Objects3D, FOLDERID_OneDrive, FOLDERID_Pictures, FOLDERID_Profile, FOLDERID_ProgramData,
        FOLDERID_ProgramFiles, FOLDERID_ProgramFilesX64, FOLDERID_ProgramFilesX86, FOLDERID_Public,
        FOLDERID_PublicDesktop, FOLDERID_PublicDocuments, FOLDERID_PublicDownloads, FOLDERID_PublicMusic,
        FOLDERID_PublicPictures, FOLDERID_PublicVideos, FOLDERID_RoamingAppData, FOLDERID_SavedGames,
        FOLDERID_SavedSearches, FOLDERID_Screenshots, FOLDERID_SkyDrive, FOLDERID_UserProfiles, FOLDERID_Videos,
        FOLDERID_Windows,
    };

    use super::{PathKey, RootKind};
    use crate::win::{folder_index, known_folder};

    /// Shell known folders that can't be protected themselves. Their contents can. Turning
    /// one into a launcher would move it away from where Windows, OneDrive backup and apps
    /// expect it.
    const KNOWN_FOLDERS: [windows_sys::core::GUID; 26] = [
        FOLDERID_Desktop,
        FOLDERID_Documents,
        FOLDERID_Downloads,
        FOLDERID_Music,
        FOLDERID_Pictures,
        FOLDERID_Videos,
        FOLDERID_Favorites,
        FOLDERID_Contacts,
        FOLDERID_Links,
        FOLDERID_SavedGames,
        FOLDERID_SavedSearches,
        FOLDERID_Objects3D,
        FOLDERID_CameraRoll,
        FOLDERID_Screenshots,
        FOLDERID_SkyDrive,
        FOLDERID_OneDrive,
        FOLDERID_RoamingAppData,
        FOLDERID_LocalAppData,
        FOLDERID_LocalAppDataLow,
        FOLDERID_Public,
        FOLDERID_PublicDesktop,
        FOLDERID_PublicDocuments,
        FOLDERID_PublicDownloads,
        FOLDERID_PublicMusic,
        FOLDERID_PublicPictures,
        FOLDERID_PublicVideos,
    ];

    pub(super) fn is_mount_root(_path: &Path, _key: &PathKey) -> bool {
        // Drive, UNC share and volume GUID roots have no parts and are handled by the caller.
        // Folder mount points are reparse points and refused by the selection scanner.
        false
    }

    #[derive(Default)]
    pub(super) struct Rules {
        /// Folders that can't be protected, and neither can a folder that contains them.
        pub(super) exact: Vec<PathKey>,
        /// The same, with everything inside them.
        pub(super) subtree: Vec<PathKey>,
        /// Folders whose direct children are all refused: the profiles folder, so every
        /// profile root (other users, `Public`, `Default`) is refused, not only this user's.
        pub(super) children: Vec<PathKey>,
    }

    fn key(p: PathBuf) -> Option<PathKey> {
        if p.is_absolute() {
            PathKey::from_absolute(&p)
        } else {
            None
        }
    }

    fn env_path(name: &str) -> Option<PathBuf> {
        std::env::var_os(name).filter(|v| !v.is_empty()).map(PathBuf::from)
    }

    fn rules() -> Rules {
        let mut subtree = Vec::new();
        for id in [
            FOLDERID_Windows,
            FOLDERID_ProgramFiles,
            FOLDERID_ProgramFilesX86,
            FOLDERID_ProgramFilesX64,
            FOLDERID_ProgramData,
        ] {
            subtree.extend(known_folder(&id).and_then(key));
        }
        for var in [
            "SystemRoot",
            "windir",
            "ProgramFiles",
            "ProgramFiles(x86)",
            "ProgramW6432",
            "ProgramData",
            "ALLUSERSPROFILE",
            "CommonProgramFiles",
            "CommonProgramFiles(x86)",
            "CommonProgramW6432",
        ] {
            subtree.extend(env_path(var).and_then(key));
        }
        subtree.extend(key(PathBuf::from(r"C:\Windows")));
        subtree.extend(key(PathBuf::from(r"C:\Program Files")));
        subtree.extend(key(PathBuf::from(r"C:\Program Files (x86)")));
        subtree.extend(key(PathBuf::from(r"C:\ProgramData")));

        let mut exact = Vec::new();
        let profile = known_folder(&FOLDERID_Profile).or_else(|| env_path("USERPROFILE"));
        if let Some(profile) = &profile {
            exact.extend(key(profile.clone()));
            exact.extend(profile.parent().map(Path::to_path_buf).and_then(key));
        }
        exact.extend(env_path("USERPROFILE").and_then(key));
        let mut profiles = Vec::new();
        profiles.extend(known_folder(&FOLDERID_UserProfiles).and_then(key));
        if let Some(drive) = env_path("SystemDrive") {
            profiles.extend(key(PathBuf::from(format!("{}\\Users", drive.display()))));
        }
        profiles.extend(key(PathBuf::from(r"C:\Users")));
        exact.extend(profiles.iter().cloned());

        for id in &KNOWN_FOLDERS {
            exact.extend(known_folder(id).and_then(key));
        }
        // `AppData`, the parent of Roaming, Local and LocalLow.
        if let Some(roaming) = known_folder(&FOLDERID_RoamingAppData) {
            exact.extend(roaming.parent().map(Path::to_path_buf).and_then(key));
        }
        for var in ["APPDATA", "LOCALAPPDATA", "PUBLIC", "OneDrive", "OneDriveConsumer", "OneDriveCommercial"] {
            exact.extend(env_path(var).and_then(key));
        }
        Rules { exact, subtree, children: profiles }
    }

    /// For `\\host\c$\...` the same path on drive `c:`, so admin shares can't dodge the rules.
    fn admin_share_as_disk(key: &PathKey) -> Option<PathKey> {
        if key.kind != RootKind::Unc {
            return None;
        }
        let share = key.root.rsplit('\\').next()?;
        let bytes = share.as_bytes();
        if bytes.len() == 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b'$' {
            Some(PathKey { kind: RootKind::Disk, root: format!("{}:", bytes[0] as char), parts: key.parts.clone() })
        } else {
            None
        }
    }

    pub(super) fn is_static_system(key: &PathKey) -> bool {
        match key.kind {
            // Device namespace and other verbatim forms are never ordinary selections.
            RootKind::Device | RootKind::Verbatim => return true,
            RootKind::Unc if key.root.ends_with("\\admin$") => return true,
            _ => {}
        }
        if key.parts.first().is_some_and(|first| first == "$recycle.bin" || first == "system volume information") {
            return true;
        }
        refused(&rules(), key)
    }

    /// Whether `rules` refuse the folder `key`, however its path is spelled: as it's written,
    /// as the path it really leads to ([`real_key`]), or as a folder with the same identity
    /// as 1 of the rules' folders ([`same_folder_as_a_rule`]).
    pub(super) fn refused(rules: &Rules, key: &PathKey) -> bool {
        // A drive root contains everything. `is_drive_root` refuses it with its own message.
        if key.parts.is_empty() {
            return false;
        }
        let matches = |k: &PathKey| {
            rules.exact.iter().chain(&rules.subtree).any(|r| r.is_within(k))
                || rules.subtree.iter().any(|r| k.is_within(r))
                || rules.children.iter().any(|r| k.is_within(r) && k.parts.len() == r.parts.len() + 1)
        };
        if matches(key) || admin_share_as_disk(key).is_some_and(|disk| matches(&disk)) {
            return true;
        }
        let real = real_key(key);
        real.as_ref().is_some_and(matches) || same_folder_as_a_rule(rules, real.as_ref().unwrap_or(key))
    }

    /// `key` as a path again. Windows ignores the case it lost.
    fn path_of(key: &PathKey) -> PathBuf {
        PathBuf::from(format!("{}\\{}", key.root, key.parts.join("\\")))
    }

    /// Where `key` really leads, when that's another path on a drive or a share: a `subst`
    /// drive, a junction or a mapped network drive followed. `None` when it's the same path,
    /// or can't be opened (a path that doesn't exist, for example).
    pub(super) fn real_key(key: &PathKey) -> Option<PathKey> {
        if !matches!(key.kind, RootKind::Disk | RootKind::Unc) {
            return None;
        }
        let real = PathKey::from_absolute(&std::fs::canonicalize(path_of(key)).ok()?)?;
        (matches!(real.kind, RootKind::Disk | RootKind::Unc) && real != *key).then_some(real)
    }

    /// Whether the folder `key` is a rule's folder or contains it, or is inside a `subtree`
    /// folder, by identity. A share of this computer (`\\localhost\data`) keeps its own
    /// spelling wherever it leads, so only this finds it.
    ///
    /// A rule's folder on a share is only opened when `key` is on a share too: a redirected
    /// folder whose server doesn't answer mustn't hold up every other selection.
    pub(super) fn same_folder_as_a_rule(rules: &Rules, key: &PathKey) -> bool {
        let Some(chosen) = folder_index(&path_of(key)) else { return false };
        let on_share = key.kind == RootKind::Unc;
        let above = |key: &PathKey| {
            let mut key = key.clone();
            std::iter::from_fn(move || {
                key.parts.pop()?;
                (!key.parts.is_empty()).then(|| key.clone())
            })
            .collect::<Vec<_>>()
        };
        // The chosen folder may hold a rule's folder: 1 of the folders above that one is it.
        let mut seen = std::collections::HashSet::new();
        for rule in rules.exact.iter().chain(&rules.subtree) {
            if rule.kind == RootKind::Unc && !on_share {
                continue;
            }
            for folder in std::iter::once(rule.clone()).chain(above(rule)) {
                let path = path_of(&folder);
                if seen.insert(path.clone()) && folder_index(&path) == Some(chosen) {
                    return true;
                }
            }
        }
        // Or it's inside a system folder, or right inside the profiles folder.
        let holders: Vec<_> = above(key).iter().map(|folder| folder_index(&path_of(folder))).collect();
        let is_one_of = |rules: &[PathKey], holders: &[Option<(u32, u64)>]| {
            rules.iter().any(|rule| folder_index(&path_of(rule)).is_some_and(|id| holders.contains(&Some(id))))
        };
        is_one_of(&rules.subtree, &holders) || is_one_of(&rules.children, holders.get(..1).unwrap_or_default())
    }
}

#[cfg(all(unix, not(target_os = "macos")))]
mod platform {
    use std::path::Path;

    use super::PathKey;

    fn home_parts() -> Option<Vec<String>> {
        let home = crate::unix::home_dir(&|k| std::env::var_os(k))?;
        PathKey::of(&home).map(|k| k.parts)
    }

    pub(super) fn is_mount_root(_path: &Path, key: &PathKey) -> bool {
        let Some(entries) = crate::storage::read_mountinfo() else {
            return false;
        };
        entries.iter().any(|e| PathKey::of(Path::new(&e.mount_point)).is_some_and(|m| &m == key))
    }

    pub(super) fn is_static_system(key: &PathKey) -> bool {
        let home = home_parts();
        super::linux_is_system(&key.parts, home.as_deref())
    }
}

#[cfg(target_os = "macos")]
mod platform {
    use std::path::Path;

    use super::PathKey;

    fn home_parts() -> Option<Vec<String>> {
        let home = crate::unix::home_dir(&|k| std::env::var_os(k))?;
        PathKey::of(&home).map(|k| k.parts)
    }

    pub(super) fn is_mount_root(path: &Path, key: &PathKey) -> bool {
        if key.parts.len() == 2 && key.parts[0] == "volumes" {
            return true;
        }
        match crate::storage::mount_point_of(path) {
            Some(mount) => PathKey::of(&mount).is_some_and(|m| &m == key),
            None => false,
        }
    }

    pub(super) fn is_static_system(key: &PathKey) -> bool {
        let home = home_parts();
        super::macos_is_system(&key.parts, home.as_deref())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parts(p: &str) -> Vec<String> {
        p.split('/').filter(|s| !s.is_empty()).map(str::to_owned).collect()
    }

    #[test]
    fn linux_rules() {
        let home = parts("/home/alice");
        let h = Some(home.as_slice());
        for p in [
            "/",
            "/bin",
            "/boot/efi",
            "/dev",
            "/etc/ssh",
            "/lib",
            "/lib64",
            "/proc/1",
            "/root",
            "/run",
            "/run/user/1000",
            "/sbin",
            "/sys",
            "/usr",
            "/usr/share",
            "/var",
            "/var/lib",
            "/home",
            "/home/alice",
            "/run/media/alice",
        ] {
            assert!(linux_is_system(&parts(p), h), "{p} must be refused");
        }
        for p in [
            "/home/alice/Documents",
            "/home/alice/Documents/Personal",
            "/mnt/nas/Shared/Personal",
            "/media/usb/x",
            "/run/media/alice/USB/Personal",
            "/srv/share/x",
            "/home/bob/x",
            "/tmp/x",
            "/homework",
        ] {
            assert!(!linux_is_system(&parts(p), h), "{p} must be allowed");
        }
        // Home under /var (Fedora Silverblue): its contents are allowed, its siblings aren't.
        let var_home = parts("/var/home/alice");
        assert!(!linux_is_system(&parts("/var/home/alice/Docs"), Some(var_home.as_slice())));
        assert!(linux_is_system(&parts("/var/home/alice"), Some(var_home.as_slice())));
        assert!(linux_is_system(&parts("/var/lib/x"), Some(var_home.as_slice())));
    }

    #[test]
    fn macos_rules() {
        let home = parts("/users/alice");
        let h = Some(home.as_slice());
        for p in [
            "/",
            "/system",
            "/system/library",
            "/library",
            "/library/preferences",
            "/applications",
            "/applications/safari.app",
            "/usr",
            "/usr/local",
            "/bin",
            "/sbin",
            "/private",
            "/private/etc",
            "/volumes",
            "/users",
            "/users/alice",
            "/dev",
        ] {
            assert!(macos_is_system(&parts(p), h), "{p} must be refused");
        }
        for p in ["/users/alice/documents", "/volumes/shared/personal", "/users/alice/library-notes", "/opt/x"] {
            assert!(!macos_is_system(&parts(p), h), "{p} must be allowed");
        }
    }

    #[test]
    fn short_name_shapes() {
        for name in ["PROGRA~1", "PERSON~1.LWF", "LOCKWE~1", "REPOR~12.PDF", "A~1", "LOCKW~AB.LWF"] {
            assert!(looks_like_short_name(name), "{name}");
        }
        for name in [
            "Report~1.pdf",
            "Program Files",
            "Personal.lwfile",
            "BACKUP~.ZIP",
            "~1",
            "TOOLONGNA~1",
            "REPORT~12.PDF",
            "PERSON~1.LWFILE",
            "notes.txt",
            "A B~1",
        ] {
            assert!(!looks_like_short_name(name), "{name}");
        }
    }

    #[cfg(not(windows))]
    #[test]
    fn long_selection_path_is_the_path_elsewhere() {
        let p = Path::new("/home/someone/PERSON~1.LWF");
        assert_eq!(long_selection_path(p).unwrap(), p);
    }

    #[test]
    fn temp_children_are_ordinary() {
        let tmp = tempfile::tempdir().unwrap();
        let p = tmp.path().join("Personal");
        assert!(!is_drive_root(&p));
        let other = AppDirs::under_base(&tmp.path().join("app")).unwrap();
        assert!(!is_system_location_with(&p, Some(&other)));
    }

    #[test]
    fn app_dirs_inside_and_ancestors_are_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path().join("lw").join("home");
        let dirs = AppDirs::under_base(&base).unwrap();
        assert!(is_system_location_with(&base, Some(&dirs)));
        assert!(is_system_location_with(&dirs.mount_root.join("session"), Some(&dirs)));
        assert!(is_system_location_with(&dirs.catalogue_path, Some(&dirs)));
        assert!(is_system_location_with(&tmp.path().join("lw"), Some(&dirs)), "an ancestor holds app data");
        assert!(!is_system_location_with(&tmp.path().join("lw-other"), Some(&dirs)));
        assert!(!is_system_location_with(&tmp.path().join("lw").join("homework"), Some(&dirs)));
    }

    #[cfg(windows)]
    mod windows {
        use std::path::PathBuf;

        use super::*;
        use windows_sys::Win32::UI::Shell::{
            FOLDERID_Profile, FOLDERID_ProgramData, FOLDERID_ProgramFiles, FOLDERID_Windows,
        };

        use crate::win::known_folder;

        #[test]
        fn drive_and_share_roots() {
            for p in [
                r"C:\",
                "c:/",
                r"D:\",
                r"\\server\share",
                r"\\server\share\",
                r"\\?\C:\",
                r"\\?\UNC\server\share\",
                r"\\?\Volume{12345678-1234-1234-1234-123456789abc}\",
                r"C:\.",
                r"C:\Windows\..",
            ] {
                assert!(is_drive_root(Path::new(p)), "{p} must be a root");
            }
            for p in [r"C:\Users\x", r"\\server\share\dir", r"Z:\Shared\Personal", r"\\?\C:\x"] {
                assert!(!is_drive_root(Path::new(p)), "{p} isn't a root");
            }
        }

        #[test]
        fn windows_system_locations() {
            let win = known_folder(&FOLDERID_Windows).unwrap();
            let pf = known_folder(&FOLDERID_ProgramFiles).unwrap();
            let pd = known_folder(&FOLDERID_ProgramData).unwrap();
            let profile = known_folder(&FOLDERID_Profile).unwrap();
            let refused = [
                win.clone(),
                win.join("System32"),
                PathBuf::from(win.to_string_lossy().to_uppercase()),
                PathBuf::from(format!("{}.", win.display())),
                PathBuf::from(format!("{}\\", win.display())),
                pf.join("Vendor").join("App"),
                pd.clone(),
                pd.join("Microsoft"),
                PathBuf::from(r"C:\Users"),
                PathBuf::from(r"c:\users"),
                profile.clone(),
                PathBuf::from(profile.to_string_lossy().to_lowercase()),
                PathBuf::from(r"C:\$Recycle.Bin\S-1-5-21"),
                PathBuf::from(r"E:\System Volume Information"),
                PathBuf::from(r"\\localhost\c$\Windows\System32"),
                PathBuf::from(r"\\localhost\ADMIN$\System32"),
                PathBuf::from(r"\\.\C:\Data"),
                PathBuf::from(r"\\?\GLOBALROOT\Device\HarddiskVolume1\Data"),
                PathBuf::from(r"\\?\C:\Windows\System32"),
                win.join("..").join(win.file_name().unwrap()),
            ];
            for p in &refused {
                assert!(is_system_location_with(p, None), "{} must be refused", p.display());
            }
            let allowed = [
                profile.join("Projects"),
                profile.join("Documents").join("Personal"),
                PathBuf::from(r"Z:\Shared\Personal"),
                PathBuf::from(r"\\nas\share\Personal"),
                PathBuf::from(r"D:\Data"),
                PathBuf::from(format!("{}-old", win.display())),
            ];
            for p in &allowed {
                assert!(!is_system_location_with(p, None), "{} must be allowed", p.display());
            }
        }

        #[test]
        fn stream_syntax_in_a_part_is_refused() {
            // `C:\Windows::$INDEX_ALLOCATION\System32` opens C:\Windows\System32: the
            // directory's index stream is the directory. Any `:` after the prefix is refused.
            let win = known_folder(&FOLDERID_Windows).unwrap();
            for p in [
                format!(r"{}::$INDEX_ALLOCATION\System32", win.display()),
                format!(r"{}:$I30:$INDEX_ALLOCATION", win.display()),
                format!(r"\\?\{}::$INDEX_ALLOCATION", win.display()),
                r"D:\Data::$INDEX_ALLOCATION\Personal".to_owned(),
                r"\\nas\share\dir:stream".to_owned(),
            ] {
                let p = PathBuf::from(p);
                assert!(is_system_location_with(&p, None), "{} must be refused", p.display());
                assert_eq!(check_selectable(&p).unwrap_err().code, ErrorCode::PathUnsafe, "{}", p.display());
            }
        }

        #[test]
        fn known_folders_and_profile_roots_are_refused() {
            use windows_sys::Win32::UI::Shell::{
                FOLDERID_Desktop, FOLDERID_Documents, FOLDERID_Downloads, FOLDERID_LocalAppData, FOLDERID_Music,
                FOLDERID_Pictures, FOLDERID_Public, FOLDERID_PublicDocuments, FOLDERID_RoamingAppData,
                FOLDERID_UserProfiles, FOLDERID_Videos,
            };
            for id in [
                FOLDERID_Desktop,
                FOLDERID_Documents,
                FOLDERID_Downloads,
                FOLDERID_Music,
                FOLDERID_Pictures,
                FOLDERID_Videos,
                FOLDERID_RoamingAppData,
                FOLDERID_LocalAppData,
                FOLDERID_Public,
                FOLDERID_PublicDocuments,
            ] {
                let Some(folder) = known_folder(&id) else { continue };
                assert!(is_system_location_with(&folder, None), "{} must be refused", folder.display());
                let upper = PathBuf::from(format!("{}\\", folder.display().to_string().to_uppercase()));
                assert!(is_system_location_with(&upper, None), "{} must be refused", upper.display());
                // Only the folder itself: what's inside it can still be protected.
                let inside = folder.join("Personal");
                assert!(!is_system_location_with(&inside, None), "{} must be allowed", inside.display());
            }
            // AppData itself.
            let roaming = known_folder(&FOLDERID_RoamingAppData).unwrap();
            assert!(is_system_location_with(roaming.parent().unwrap(), None));
            // Every profile root, not only the current user's.
            let profiles = known_folder(&FOLDERID_UserProfiles).unwrap();
            for name in ["Public", "Default", "Some Other User"] {
                assert!(is_system_location_with(&profiles.join(name), None), "{name}");
            }
            assert!(!is_system_location_with(&profiles.join("Some Other User").join("Docs"), None));
            // OneDrive roots, when this account has them.
            for var in ["OneDrive", "OneDriveConsumer", "OneDriveCommercial"] {
                if let Some(root) = std::env::var_os(var).filter(|v| !v.is_empty()).map(PathBuf::from) {
                    assert!(is_system_location_with(&root, None), "{var} root {} must be refused", root.display());
                }
            }
        }

        /// Rules with 1 known folder, as on a computer whose Documents folder was moved there.
        fn rules_with(documents: &Path) -> platform::Rules {
            platform::Rules { exact: vec![PathKey::of(documents).unwrap()], ..platform::Rules::default() }
        }

        /// With Documents moved to `D:\Sam\Documents`, protecting `D:\Sam` would take it
        /// along. The folders next to it and inside it stay selectable.
        #[test]
        fn a_folder_that_contains_a_redirected_known_folder_is_refused() {
            let tmp = tempfile::tempdir().unwrap();
            let sam = tmp.path().join("Sam");
            let documents = sam.join("Documents");
            std::fs::create_dir_all(documents.join("Personal")).unwrap();
            std::fs::create_dir_all(tmp.path().join("Samples")).unwrap();
            let rules = rules_with(&documents);
            let refused = |path: &Path| platform::refused(&rules, &PathKey::of(path).unwrap());
            assert!(refused(&documents));
            assert!(refused(&sam), "it contains Documents");
            assert!(refused(tmp.path()), "so does this one, further up");
            assert!(!refused(&documents.join("Personal")));
            assert!(!refused(&tmp.path().join("Samples")));
            assert!(!refused(&sam.join("Other")), "a folder that isn't there yet");
            // By name alone, for a folder on a disk that isn't here.
            let away = rules_with(Path::new(r"Q:\Sam\Documents"));
            assert!(platform::refused(&away, &PathKey::of(Path::new(r"q:\SAM")).unwrap()));
            assert!(!platform::refused(&away, &PathKey::of(Path::new(r"Q:\Samuel")).unwrap()));
        }

        /// Another spelling of a known folder, or of a folder that contains it, is refused too.
        /// A junction stands in for a `subst` drive: both lead to the folder by another path.
        #[test]
        fn another_path_to_a_known_folder_is_refused() {
            let tmp = tempfile::tempdir().unwrap();
            let sam = tmp.path().join("Sam");
            let documents = sam.join("Documents");
            std::fs::create_dir_all(documents.join("Personal")).unwrap();
            let links = tempfile::tempdir().unwrap();
            let to_sam = links.path().join("to-sam");
            crate::test_support::create_junction(&to_sam, &sam);
            let rules = rules_with(&documents);
            let refused = |path: &Path| platform::refused(&rules, &PathKey::of(path).unwrap());
            assert!(refused(&to_sam), "the folder that contains Documents");
            assert!(refused(&to_sam.join("Documents")));
            assert!(!refused(&to_sam.join("Documents").join("Personal")));
            assert!(!refused(links.path()));
            // The other way round: the known folder is the one named through the junction.
            let through = rules_with(&to_sam.join("Documents"));
            assert!(platform::refused(&through, &PathKey::of(&sam).unwrap()));
            assert!(platform::refused(&through, &PathKey::of(&documents).unwrap()));
            // A system folder and everything in it.
            let system = platform::Rules { subtree: vec![PathKey::of(&sam).unwrap()], ..platform::Rules::default() };
            assert!(platform::refused(&system, &PathKey::of(&to_sam.join("Documents").join("Personal")).unwrap()));
        }

        /// A share of this computer keeps its own spelling wherever it leads, so its folders are
        /// recognised by identity. The drive's own share stands in for one made by hand.
        #[test]
        fn a_share_of_this_computer_doesnt_hide_a_known_folder() {
            let tmp = tempfile::tempdir().unwrap();
            let sam = std::fs::canonicalize(tmp.path()).unwrap().join("Sam");
            let documents = sam.join("Documents");
            std::fs::create_dir_all(documents.join("Personal")).unwrap();
            let shared = |path: &Path| {
                let text = path.to_string_lossy().replacen(r"\\?\", "", 1);
                PathBuf::from(format!(r"\\localhost\{}$\{}", &text[..1], &text[3..]))
            };
            if !shared(&sam).is_dir() {
                println!("SKIPPED: this account can't open {}", shared(&sam).display());
                return;
            }
            let rules = rules_with(&documents);
            let same = |path: &Path| platform::same_folder_as_a_rule(&rules, &PathKey::of(path).unwrap());
            assert!(same(&shared(&documents)));
            assert!(same(&shared(&sam)), "it contains Documents");
            assert!(!same(&shared(&documents.join("Personal"))));
            let system = platform::Rules { subtree: vec![PathKey::of(&sam).unwrap()], ..platform::Rules::default() };
            let inside = PathKey::of(&shared(&documents.join("Personal"))).unwrap();
            assert!(platform::same_folder_as_a_rule(&system, &inside), "inside a system folder");
        }

        /// Lockwell's own folders are found behind another path too.
        #[test]
        fn another_path_to_lockwells_own_folders_is_refused() {
            let tmp = tempfile::tempdir().unwrap();
            let base = tmp.path().join("lw").join("home");
            std::fs::create_dir_all(&base).unwrap();
            let dirs = AppDirs::under_base(&base).unwrap();
            let links = tempfile::tempdir().unwrap();
            let link = links.path().join("to-lw");
            crate::test_support::create_junction(&link, &tmp.path().join("lw"));
            assert!(is_system_location_with(&link, Some(&dirs)), "it contains them");
            assert!(is_system_location_with(&link.join("home"), Some(&dirs)));
            assert!(!is_system_location_with(links.path(), Some(&dirs)));
        }

        /// The short alias of a launcher or reserved folder can't dodge the name checks:
        /// the selection is expanded to its long name first.
        #[test]
        fn long_selection_path_expands_short_names() {
            use std::os::windows::ffi::{OsStrExt, OsStringExt};
            use windows_sys::Win32::Storage::FileSystem::GetShortPathNameW;
            let tmp = tempfile::tempdir().unwrap();
            let long = std::fs::canonicalize(tmp.path()).unwrap().join("Personal.lwfile");
            std::fs::write(&long, b"x").unwrap();
            let wide: Vec<u16> = long.as_os_str().encode_wide().chain(Some(0)).collect();
            let mut buf = vec![0u16; 1024];
            // SAFETY: `wide` is NUL-terminated and `buf` is writable for its full length.
            let n = unsafe { GetShortPathNameW(wide.as_ptr(), buf.as_mut_ptr(), buf.len() as u32) } as usize;
            assert!(n > 0 && n < buf.len());
            let short = PathBuf::from(std::ffi::OsString::from_wide(&buf[..n]));
            if short.file_name() == long.file_name() {
                println!("SKIPPED: this volume makes no short names");
                return;
            }
            let expanded = long_selection_path(&short).unwrap();
            assert_eq!(expanded.file_name(), long.file_name(), "{}", short.display());
            // A short-looking part that doesn't exist can't be expanded.
            let missing = tmp.path().join("NOPE~1").join("x");
            assert_eq!(long_selection_path(&missing).unwrap_err().code, ErrorCode::PathUnsafe);
        }

        #[test]
        fn short_names_are_expanded() {
            // The 8.3 alias of Program Files exists on most system drives. When the volume has
            // short names turned off the alias doesn't exist and there is nothing to dodge.
            let short = PathBuf::from(r"C:\PROGRA~1");
            if short.exists() {
                assert!(is_system_location_with(&short, None));
                assert!(is_system_location_with(&short.join("NotThere").join("Deeper"), None));
            }
        }

        #[test]
        fn check_selectable_codes() {
            assert_eq!(check_selectable(Path::new(r"C:\")).unwrap_err().code, ErrorCode::InvalidSelection);
            let win = known_folder(&FOLDERID_Windows).unwrap();
            assert_eq!(check_selectable(&win).unwrap_err().code, ErrorCode::InvalidSelection);
            let tmp = tempfile::tempdir().unwrap();
            check_selectable(&tmp.path().join("Personal")).unwrap();
        }
    }
}
