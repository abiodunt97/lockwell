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
//! services leave there. It reads names, links, folder listings and settings, and never
//! opens a file in the folder. A service it doesn't know isn't found.
//!
//! It checks the path as given and the path with every link resolved, which on macOS also
//! has each name in the case the volume keeps. So a link into a sync folder, another letter
//! case and macOS's `/System/Volumes/Data/Users/…` form of a path are found too. The home
//! folder and the sync roots the environment names compare by identity (device and inode,
//! or volume and file ID on Windows), not by spelling. When a link on the way can't be
//! followed, a sync folder behind it can't be ruled out, so the folder counts as synced.
//!
//! * Every platform: the marker files of Dropbox, Syncthing, Resilio Sync, Nextcloud and
//!   ownCloud (their sync journal, `.sync_<hex>.db`), Google Drive's mirrored My Drive,
//!   Synology Drive, MEGA, FreeFileSync and OneDrive's classic client ([`MARKERS`]).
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
//! * Linux: the markers, and the folder the OneDrive client for Linux syncs: `sync_dir` in
//!   its settings (`$XDG_CONFIG_HOME/onedrive/config`), or `~/OneDrive` once it's set up
//!   ([`linux_onedrive_root`]).

use std::collections::HashMap;
use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::sync::{LazyLock, Mutex, PoisonError};
use std::time::{Duration, Instant, SystemTime};

/// How long [`sync_service`] keeps an answer for a folder. Looking lists every folder above an
/// item, and the desktop app's list asks about each locked item again and again. Short enough
/// that a sync service that starts copying a folder is soon noticed.
const ANSWER_KEPT: Duration = Duration::from_secs(120);

/// The answers of [`sync_service`], per folder.
type Answers = Mutex<HashMap<PathBuf, Answer>>;

struct Answer {
    at: Instant,
    /// When the folder itself last changed: a sync service that puts its marker in it is
    /// noticed at once.
    changed: SystemTime,
    service: Option<String>,
}

/// The name of the sync service that copies the folder `dir` (or a folder above it) to
/// other devices, or `None` when none is found. The answer is at most [`ANSWER_KEPT`] old.
pub fn sync_service(dir: &Path) -> Option<String> {
    static ANSWERS: LazyLock<Answers> = LazyLock::new(Mutex::default);
    kept_answer(&ANSWERS, dir, Instant::now(), || sync_service_now(dir))
}

/// The answer for `dir`: the kept one while it's younger than [`ANSWER_KEPT`] and the folder
/// hasn't changed since, else what `look` finds now. A folder that can't be read, and one
/// whose real place isn't known ([`UNRESOLVED`]), is looked at every time: a share that's away
/// for a moment mustn't decide anything for minutes. Nothing is read while the answers are
/// held, so a share that doesn't answer never holds up other folders.
fn kept_answer(answers: &Answers, dir: &Path, now: Instant, look: impl FnOnce() -> Option<String>) -> Option<String> {
    let changed = std::fs::metadata(dir).and_then(|md| md.modified()).ok();
    let held = || answers.lock().unwrap_or_else(PoisonError::into_inner);
    {
        let mut answers = held();
        answers.retain(|_, answer| now.saturating_duration_since(answer.at) < ANSWER_KEPT);
        if let Some(answer) = answers.get(dir)
            && Some(answer.changed) == changed
        {
            return answer.service.clone();
        }
    }
    let service = look();
    match changed {
        Some(changed) if service.as_deref() != Some(UNRESOLVED) => {
            held().insert(dir.to_path_buf(), Answer { at: now, changed, service: service.clone() });
        }
        _ => {
            held().remove(dir);
        }
    }
    service
}

/// [`sync_service`], looked up now.
pub(crate) fn sync_service_now(dir: &Path) -> Option<String> {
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

/// The service named when the folder's real location can't be worked out: a link on the
/// way leads nowhere or can't be followed, or a folder on the way can't be read. A sync
/// folder behind it can't be ruled out, so the folder counts as synced.
const UNRESOLVED: &str = "a sync service";

/// [`sync_service`] without the Windows API calls, with the environment's sync folders,
/// the home folder and Finder's settings passed in, so tests can set them.
fn sync_service_with(
    dir: &Path,
    roots: &[(PathBuf, &'static str)],
    home: Option<&Path>,
    finder: &dyn Fn(&str) -> Option<bool>,
) -> Option<String> {
    // The folders on the way to `dir` as given and as it really is, each once.
    let real = real_path(dir);
    let mut folders: Vec<&Path> = Vec::new();
    for form in std::iter::once(dir).chain(real.as_deref()) {
        for folder in form.ancestors() {
            if !folders.contains(&folder) {
                folders.push(folder);
            }
        }
    }
    if let Some(name) = by_environment(&folders, roots) {
        return Some(name.to_string());
    }
    for folder in &folders {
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
    // Listing folders costs more than looking up a name, so it comes last.
    if folders.iter().any(|folder| holds_sync_journal(folder)) {
        return Some("Nextcloud or ownCloud".into());
    }
    if real.is_none() && holds_a_link(dir) {
        return Some(UNRESOLVED.into());
    }
    None
}

/// Where `dir` really is: links resolved, `.` and `..` gone, and on macOS each name in the
/// case the volume keeps (`/users/ME/library` is `/Users/me/Library`). Folders at the end
/// that don't exist are kept as given, since they can't be links. `None` when it can't be
/// worked out.
fn real_path(dir: &Path) -> Option<PathBuf> {
    let mut missing = Vec::new();
    let mut existing = dir;
    while let Err(error) = std::fs::symlink_metadata(existing) {
        if error.kind() != std::io::ErrorKind::NotFound {
            return None;
        }
        missing.push(existing.file_name()?);
        existing = existing.parent()?;
    }
    let mut real = std::fs::canonicalize(existing).ok()?;
    real.extend(missing.iter().rev());
    Some(real)
}

/// True when a folder on the way to `dir` is a link (on Windows any reparse point), or
/// can't be read for a reason other than not being there.
fn holds_a_link(dir: &Path) -> bool {
    dir.ancestors().any(|folder| match std::fs::symlink_metadata(folder) {
        #[cfg(unix)]
        Ok(md) => md.file_type().is_symlink(),
        #[cfg(windows)]
        Ok(md) => crate::win::is_link_or_reparse(&md),
        Err(error) => error.kind() != std::io::ErrorKind::NotFound,
    })
}

/// What `path` leads to, links followed: device and inode on macOS and Linux, volume serial
/// number and file ID on Windows. `None` when it can't be read.
fn folder_id(path: &Path) -> Option<(u64, u128)> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        std::fs::metadata(path).ok().map(|md| (md.dev(), u128::from(md.ino())))
    }
    #[cfg(windows)]
    {
        crate::win::file_id(path)
    }
}

/// The sync folders the environment names: `%OneDrive%`, `%OneDriveConsumer%` and
/// `%OneDriveCommercial%` on Windows, and the OneDrive client's folder on Linux.
fn env_roots() -> Vec<(PathBuf, &'static str)> {
    #[cfg(windows)]
    {
        ["OneDrive", "OneDriveConsumer", "OneDriveCommercial"]
            .into_iter()
            .filter_map(std::env::var_os)
            .map(PathBuf::from)
            .filter(|path| path.is_absolute())
            .map(|path| (path, "OneDrive"))
            .collect()
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let lookup = |key: &str| std::env::var_os(key);
        let Some(home) = crate::unix::home_dir(&lookup) else { return Vec::new() };
        let config_home = lookup("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .filter(|path| path.is_absolute())
            .unwrap_or_else(|| home.join(".config"));
        linux_onedrive_root(&config_home, &home).map(|root| (root, "OneDrive")).into_iter().collect()
    }
    #[cfg(target_os = "macos")]
    {
        Vec::new()
    }
}

/// Most bytes of the OneDrive client's settings that are read. Its own file is a few KiB.
#[cfg(any(all(unix, not(target_os = "macos")), test))]
const ONEDRIVE_CONFIG_LIMIT: u64 = 64 * 1024;

/// The folder the OneDrive client for Linux (abraunegg/onedrive) syncs: `sync_dir` in
/// `<config_home>/onedrive/config`, or its default `~/OneDrive` when its settings folder is
/// there without one. `None` when the client isn't set up for this user. Other settings
/// folders (`--confdir`, for a second account) aren't looked for.
#[cfg(any(all(unix, not(target_os = "macos")), test))]
fn linux_onedrive_root(config_home: &Path, home: &Path) -> Option<PathBuf> {
    let folder = config_home.join("onedrive");
    if !std::fs::metadata(&folder).is_ok_and(|md| md.is_dir()) {
        return None;
    }
    let named =
        read_small_file(&folder.join("config"), ONEDRIVE_CONFIG_LIMIT).and_then(|text| onedrive_sync_dir(&text, home));
    Some(named.unwrap_or_else(|| home.join("OneDrive")))
}

/// The text of the regular file at `path` when it has at most `limit` bytes and is UTF-8.
/// A link is followed, since people keep settings in a dotfiles folder and link to them,
/// but only a regular file is read: the type is checked on the open file, and the open
/// doesn't wait, so a FIFO or a device put there can't stall or flood the check.
#[cfg(any(all(unix, not(target_os = "macos")), test))]
fn read_small_file(path: &Path, limit: u64) -> Option<String> {
    use std::io::Read;
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::custom_flags(&mut options, libc::O_NONBLOCK);
    let file = options.open(path).ok()?;
    let md = file.metadata().ok()?;
    if !md.is_file() || md.len() > limit {
        return None;
    }
    let mut text = String::new();
    file.take(limit + 1).read_to_string(&mut text).ok()?;
    (text.len() as u64 <= limit).then_some(text)
}

/// The `sync_dir` the OneDrive client's settings name, with `~` or `$HOME` at the start
/// replaced by `home`. Lines are `key = "value"`, and `#` starts a comment line. The last
/// setting wins, as in the client. `None` when there is none or it isn't absolute.
#[cfg(any(all(unix, not(target_os = "macos")), test))]
fn onedrive_sync_dir(text: &str, home: &Path) -> Option<PathBuf> {
    let value = text
        .lines()
        .map(str::trim)
        .filter(|line| !line.starts_with('#') && !line.starts_with(';'))
        .filter_map(|line| line.split_once('='))
        .filter(|(key, _)| key.trim() == "sync_dir")
        .map(|(_, value)| value.trim())
        .next_back()?;
    let value = value.strip_prefix('"').and_then(|v| v.strip_suffix('"')).unwrap_or(value);
    let rest = ["~", "${HOME}", "$HOME"].iter().find_map(|prefix| value.strip_prefix(prefix));
    let path = match rest {
        Some("") => home.to_path_buf(),
        Some(rest) if rest.starts_with('/') => home.join(rest.trim_start_matches('/')),
        // `~user/…` and `$HOMEDIR/…` aren't this user's home.
        Some(_) => return None,
        None => PathBuf::from(value),
    };
    path.is_absolute().then_some(path)
}

/// The service whose root is one of `folders` (the folders on the way to an item). They
/// compare as given, with the root canonicalised (long names, the `\\?\` form, links
/// resolved), and by identity, so any spelling that leads to the root counts.
fn by_environment(folders: &[&Path], roots: &[(PathBuf, &'static str)]) -> Option<&'static str> {
    if roots.is_empty() {
        return None;
    }
    let ids: Vec<_> = folders.iter().map(|folder| folder_id(folder)).collect();
    roots
        .iter()
        .find(|(root, _)| {
            let canonical_root = std::fs::canonicalize(root).ok();
            let root_id = folder_id(root);
            let spelled = |folder: &&Path| {
                same_spelling(folder, root) || canonical_root.as_deref().is_some_and(|r| same_spelling(folder, r))
            };
            folders.iter().any(spelled) || root_id.is_some_and(|root_id| ids.contains(&Some(root_id)))
        })
        .map(|(_, name)| *name)
}

/// True when `a` and `b` are spelled the same, as [`within`] compares.
fn same_spelling(a: &Path, b: &Path) -> bool {
    within(a, b) && within(b, a)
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

/// What has to be at a marker's name for it to count.
#[derive(Debug, Clone, Copy)]
enum Marker {
    /// Anything, a file or a folder.
    Any,
    /// A file. A folder of that name is something else.
    File,
    /// A folder that holds at least 1 of these names.
    FolderWith(&'static [&'static str]),
}

/// Files and folders that sync services keep in the top folder they sync.
const MARKERS: [(&str, Marker, &str); 14] = [
    // Dropbox keeps a `.dropbox` file in its folder. `~/.dropbox` is the folder of its own
    // settings on macOS and Linux, which says nothing about the home folder.
    (".dropbox", Marker::File, "Dropbox"),
    (".dropbox.cache", Marker::Any, "Dropbox"),
    (".stfolder", Marker::Any, "Syncthing"),
    // Resilio Sync's `.sync` folder holds the folder's `ID` and its `IgnoreList`. Other
    // programs make `.sync` folders too, and Resilio keeps its own settings in one on Linux.
    (".sync", Marker::FolderWith(&["ID", "IgnoreList"]), "Resilio Sync"),
    (".owncloudsync.log", Marker::Any, "Nextcloud or ownCloud"),
    (".nextcloudsync.log", Marker::Any, "Nextcloud"),
    (".sync_journal.db", Marker::Any, "Nextcloud or ownCloud"),
    // Google Drive for desktop's working folders in a mirrored My Drive.
    (".tmp.drivedownload", Marker::Any, "Google Drive"),
    (".tmp.driveupload", Marker::Any, "Google Drive"),
    // Synology Drive Client's working folder in each folder it syncs.
    (".SynologyWorkingDirectory", Marker::Any, "Synology Drive"),
    // MEGA's local rubbish folder in each folder it syncs, on macOS and Linux.
    (".debris", Marker::Any, "MEGA"),
    // FreeFileSync's database in both folders of a 2-way sync: `.sync.ffs_db` from current
    // versions, `sync.ffs_db` from older ones. RealTimeSync can run it on every change.
    (".sync.ffs_db", Marker::File, "FreeFileSync"),
    ("sync.ffs_db", Marker::File, "FreeFileSync"),
    // The OneDrive client's file in the top folder it syncs, from before it moved to
    // ~/Library/CloudStorage on macOS (also seen on Windows).
    (".849C9593-D756-4E56-8D6E-42412F2A707B", Marker::Any, "OneDrive"),
];

fn by_marker(folder: &Path) -> Option<&'static str> {
    // `symlink_metadata` only reads the folder's entry for the name: no file is opened, and a
    // link isn't followed.
    let entry = |name: &str| std::fs::symlink_metadata(folder.join(name)).ok();
    MARKERS
        .iter()
        .find(|(name, marker, _)| match marker {
            Marker::Any => entry(name).is_some(),
            Marker::File => entry(name).is_some_and(|md| md.is_file()),
            Marker::FolderWith(inside) => {
                entry(name).is_some_and(|md| md.is_dir())
                    && inside.iter().any(|inner| std::fs::symlink_metadata(folder.join(name).join(inner)).is_ok())
            }
        })
        .map(|(_, _, service)| *service)
}

/// True when `folder` holds the sync journal of a Nextcloud or ownCloud client. Its name
/// holds a hash ([`is_sync_journal`]), so the folder is listed. Only names are read. A
/// folder that can't be listed holds none.
fn holds_sync_journal(folder: &Path) -> bool {
    std::fs::read_dir(folder).is_ok_and(|entries| {
        entries.filter_map(Result::ok).any(|entry| entry.file_name().to_str().is_some_and(is_sync_journal))
    })
}

/// The sync journal of a Nextcloud or ownCloud client, `.sync_<hex>.db` in current ones
/// (`._sync_<hex>.db` in ownCloud 2.3 and 2.4), or SQLite's `-wal` or `-shm` file next to it.
/// `.sync_journal.db`, from older clients, is in [`MARKERS`].
fn is_sync_journal(name: &str) -> bool {
    let Some(rest) = name.strip_prefix(".sync_").or_else(|| name.strip_prefix("._sync_")) else {
        return false;
    };
    let rest = rest.strip_suffix("-wal").or_else(|| rest.strip_suffix("-shm")).unwrap_or(rest);
    rest.strip_suffix(".db").is_some_and(|hex| !hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit()))
}

/// Folders a service is known by from where they are. Names compare without case: the
/// path may be typed in another case than the volume keeps.
fn by_location(folder: &Path, home: Option<&Path>) -> Option<String> {
    let name = folder.file_name().and_then(OsStr::to_str)?;
    let named = |folder: Option<&Path>, expected: &str| {
        folder.and_then(Path::file_name).and_then(OsStr::to_str).is_some_and(|n| n.eq_ignore_ascii_case(expected))
    };
    let parent = folder.parent();
    let grandparent = parent.and_then(Path::parent);
    if cfg!(windows) && name.eq_ignore_ascii_case("iCloudDrive") {
        return Some("iCloud Drive".into());
    }
    // Google Drive for desktop mirrors My Drive into the profile folder by default. Backup
    // and Sync, its predecessor, used `Google Drive` there.
    if cfg!(windows)
        && (name.eq_ignore_ascii_case("My Drive") || name.eq_ignore_ascii_case("Google Drive"))
        && home.zip(parent).is_some_and(|(home, parent)| same_folder(parent, home))
    {
        return Some("Google Drive".into());
    }
    if named(parent, "Mobile Documents") && named(grandparent, "Library") {
        return Some("iCloud Drive".into());
    }
    // macOS File Provider folders: ~/Library/CloudStorage/<Service>-<account>.
    if named(parent, "CloudStorage") && named(grandparent, "Library") {
        let service = name.split('-').next().filter(|service| !service.is_empty()).unwrap_or("a cloud service");
        return Some(if service.eq_ignore_ascii_case("GoogleDrive") {
            "Google Drive".to_string()
        } else {
            service.to_string()
        });
    }
    None
}

/// The same folder: spelled the same ([`same_spelling`]), or the same identity
/// ([`folder_id`]), so links, letter case and macOS's `/System/Volumes/Data` form of a path
/// don't matter.
fn same_folder(a: &Path, b: &Path) -> bool {
    same_spelling(a, b) || folder_id(a).is_some_and(|id| folder_id(b) == Some(id))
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

    /// The app's list asks for the same folders again and again. The answer is looked up once,
    /// then again after [`ANSWER_KEPT`], when the folder changed, and always while it isn't
    /// certain.
    #[test]
    fn an_answer_is_kept_for_a_few_minutes_per_folder() {
        let tmp = tempfile::tempdir().unwrap();
        let (work, home) = (tmp.path().join("Work"), tmp.path().join("Home"));
        std::fs::create_dir_all(&work).unwrap();
        std::fs::create_dir_all(&home).unwrap();
        let answers = Answers::default();
        let looks = std::cell::Cell::new(0);
        let ask = |dir: &Path, now: Instant, found: Option<&str>| {
            kept_answer(&answers, dir, now, || {
                looks.set(looks.get() + 1);
                found.map(str::to_owned)
            })
        };
        let start = Instant::now();
        assert_eq!(ask(&work, start, None), None);
        assert_eq!(ask(&work, start + ANSWER_KEPT / 2, Some("Dropbox")), None, "kept");
        assert_eq!(looks.get(), 1);
        assert_eq!(ask(&home, start, Some("Syncthing")).as_deref(), Some("Syncthing"), "each folder has its own");
        assert_eq!(looks.get(), 2);
        // A sync service that started meanwhile is found once the answer is old.
        assert_eq!(ask(&work, start + ANSWER_KEPT, Some("Dropbox")).as_deref(), Some("Dropbox"));
        assert_eq!(looks.get(), 3);

        // A marker in the folder itself changes the folder, so it's found at once. Some file
        // systems only count time in steps of a few milliseconds.
        let later = start + ANSWER_KEPT + Duration::from_secs(1);
        std::thread::sleep(Duration::from_millis(50));
        std::fs::create_dir(work.join(".stfolder")).unwrap();
        assert_eq!(ask(&work, later, Some("Syncthing")).as_deref(), Some("Syncthing"));
        assert_eq!(looks.get(), 4);

        // Never kept: a folder that's gone or can't be read, and a place that isn't known.
        let gone = tmp.path().join("Gone");
        for _ in 0..2 {
            assert_eq!(ask(&gone, later, None), None);
            assert_eq!(ask(&home, start + ANSWER_KEPT, Some(UNRESOLVED)).as_deref(), Some(UNRESOLVED));
        }
        assert_eq!(looks.get(), 8);
    }

    /// The kept answers are behind the function everyone calls.
    #[test]
    fn sync_service_keeps_its_answer() {
        let tmp = tempfile::tempdir().unwrap();
        let inner = tmp.path().join("Shared").join("Work");
        std::fs::create_dir_all(&inner).unwrap();
        assert_eq!(sync_service(&inner), None);
        // In the folder above, so the item's own folder doesn't change.
        std::fs::write(tmp.path().join("Shared").join(".dropbox"), b"{}").unwrap();
        assert_eq!(sync_service(&inner), None, "the answer is still young");
        assert_eq!(sync_service_now(&inner).as_deref(), Some("Dropbox"));
    }

    #[test]
    fn markers_in_the_folder_or_above_are_found() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("Dropbox");
        let inner = root.join("Work").join("Taxes");
        std::fs::create_dir_all(&inner).unwrap();
        assert_eq!(sync_service_now(&inner), None);
        std::fs::write(root.join(".dropbox"), b"{}").unwrap();
        assert_eq!(sync_service_now(&inner).as_deref(), Some("Dropbox"));
        assert_eq!(sync_service_now(&root).as_deref(), Some("Dropbox"));

        let other = tmp.path().join("Shared");
        std::fs::create_dir_all(other.join(".stfolder")).unwrap();
        assert_eq!(sync_service_now(&other).as_deref(), Some("Syncthing"));

        let mirror = tmp.path().join("Mirror");
        std::fs::create_dir_all(mirror.join(".tmp.drivedownload")).unwrap();
        assert_eq!(sync_service_now(&mirror.join("Taxes")).as_deref(), Some("Google Drive"));
    }

    #[test]
    fn known_locations_are_found() {
        let cloud = Path::new("/Users/someone/Library/CloudStorage/GoogleDrive-someone@example.com/My Drive");
        assert_eq!(sync_service_now(cloud).as_deref(), Some("Google Drive"));
        let onedrive = Path::new("/Users/someone/Library/CloudStorage/OneDrive-Personal/Documents");
        assert_eq!(sync_service_now(onedrive).as_deref(), Some("OneDrive"));
        let icloud = Path::new("/Users/someone/Library/Mobile Documents/com~apple~CloudDocs/Notes");
        assert_eq!(sync_service_now(icloud).as_deref(), Some("iCloud Drive"));
        // Typed in another case than the volume keeps, which macOS's volumes accept.
        let lower = Path::new("/users/someone/library/cloudstorage/googledrive-someone@example.com/My Drive");
        assert_eq!(sync_service_now(lower).as_deref(), Some("Google Drive"));
        let upper = Path::new("/USERS/SOMEONE/LIBRARY/MOBILE DOCUMENTS/com~apple~CloudDocs/Notes");
        assert_eq!(sync_service_now(upper).as_deref(), Some("iCloud Drive"));
    }

    /// Synology Drive, MEGA, FreeFileSync (both database names) and OneDrive's classic
    /// client leave these in the top folder they sync.
    #[test]
    fn more_services_are_found_by_their_markers() {
        let tmp = tempfile::tempdir().unwrap();
        for (i, (marker, folder, service)) in [
            (".SynologyWorkingDirectory", true, "Synology Drive"),
            (".debris", true, "MEGA"),
            (".sync.ffs_db", false, "FreeFileSync"),
            ("sync.ffs_db", false, "FreeFileSync"),
            (".849C9593-D756-4E56-8D6E-42412F2A707B", false, "OneDrive"),
        ]
        .into_iter()
        .enumerate()
        {
            let root = tmp.path().join(i.to_string());
            let inner = root.join("Work").join("Taxes");
            std::fs::create_dir_all(&inner).unwrap();
            assert_eq!(sync_service_with(&inner, &[], None, &none), None, "{marker}");
            if folder {
                std::fs::create_dir(root.join(marker)).unwrap();
            } else {
                std::fs::write(root.join(marker), b"").unwrap();
            }
            assert_eq!(sync_service_with(&inner, &[], None, &none).as_deref(), Some(service), "{marker}");
        }
    }

    /// Folders of the services' own settings share a marker's name: `~/.dropbox` (Dropbox's
    /// settings on macOS and Linux) and a `.sync` folder that isn't Resilio's don't make the
    /// home folder synced. The real markers still count.
    #[test]
    fn settings_folders_named_like_markers_dont_count() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("home");
        let inner = home.join("Projects").join("Taxes");
        std::fs::create_dir_all(&inner).unwrap();
        std::fs::create_dir_all(home.join(".dropbox").join("instance1")).unwrap();
        std::fs::write(home.join(".dropbox").join("info.json"), b"{}").unwrap();
        std::fs::create_dir_all(home.join(".sync")).unwrap();
        std::fs::write(home.join(".sync").join("settings.dat"), b"").unwrap();
        std::fs::create_dir_all(home.join(".sync.ffs_db")).unwrap();
        assert_eq!(sync_service_with(&inner, &[], None, &none), None);

        let resilio = tmp.path().join("Shared");
        std::fs::create_dir_all(resilio.join(".sync")).unwrap();
        std::fs::write(resilio.join(".sync").join("ID"), b"").unwrap();
        assert_eq!(sync_service_with(&resilio, &[], None, &none).as_deref(), Some("Resilio Sync"));
        let dropbox = home.join("Dropbox");
        std::fs::create_dir_all(&dropbox).unwrap();
        std::fs::write(dropbox.join(".dropbox"), b"{\"tag\": \"dropbox\"}").unwrap();
        assert_eq!(sync_service_with(&dropbox.join("Taxes"), &[], None, &none).as_deref(), Some("Dropbox"));
    }

    /// The OneDrive client for Linux: `sync_dir` in its settings, `~` and `$HOME` replaced,
    /// the last one winning, comments skipped. Unix only: `/home/…` isn't absolute on Windows.
    #[cfg(unix)]
    #[test]
    fn the_linux_onedrive_settings_are_read() {
        let home = Path::new("/home/sam");
        let read = |text: &str| onedrive_sync_dir(text, home);
        assert_eq!(read("# sync_dir = \"~/Elsewhere\"\n"), None);
        assert_eq!(read("sync_dir = \"~/OneDrive Work\"\n"), Some(PathBuf::from("/home/sam/OneDrive Work")));
        assert_eq!(read("  sync_dir=\"/data/od\"  \n"), Some(PathBuf::from("/data/od")));
        assert_eq!(read("sync_dir = \"$HOME/od\""), Some(PathBuf::from("/home/sam/od")));
        assert_eq!(read("sync_dir = \"${HOME}/od\""), Some(PathBuf::from("/home/sam/od")));
        assert_eq!(read("sync_dir = \"~\""), Some(PathBuf::from("/home/sam")));
        assert_eq!(read("sync_dir = \"/a\"\nsync_dir = \"/b\"\n"), Some(PathBuf::from("/b")));
        assert_eq!(read("skip_dir = \"/x\"\nsync_dir_extra = \"/y\"\n"), None);
        // Not this user's home, or not absolute.
        assert_eq!(read("sync_dir = \"~alex/od\""), None);
        assert_eq!(read("sync_dir = \"$HOMEDIR/od\""), None);
        assert_eq!(read("sync_dir = \"od\""), None);
    }

    /// The client's folder is found when it's set up: from its settings, or its default
    /// `~/OneDrive`. Without its settings folder nothing is.
    #[test]
    fn the_linux_onedrive_folder_is_found() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("home");
        let config = home.join(".config");
        std::fs::create_dir_all(&config).unwrap();
        assert_eq!(linux_onedrive_root(&config, &home), None, "not set up");
        let settings = config.join("onedrive");
        std::fs::create_dir(&settings).unwrap();
        assert_eq!(linux_onedrive_root(&config, &home), Some(home.join("OneDrive")), "the default");
        std::fs::write(settings.join("config"), "# Configuration for OneDrive Linux Client\nsync_dir = \"~/Cloud\"\n")
            .unwrap();
        let root = linux_onedrive_root(&config, &home).unwrap();
        assert_eq!(root, home.join("Cloud"));
        // Then items in it count as synced.
        let inner = root.join("Work");
        std::fs::create_dir_all(&inner).unwrap();
        let roots = vec![(root, "OneDrive")];
        assert_eq!(sync_service_with(&inner, &roots, None, &none).as_deref(), Some("OneDrive"));
        // A settings file that's too large isn't read, and the default stands in for it.
        std::fs::write(settings.join("config"), "#".repeat(ONEDRIVE_CONFIG_LIMIT as usize + 1)).unwrap();
        assert_eq!(linux_onedrive_root(&config, &home), Some(home.join("OneDrive")));
    }

    /// Settings are read only from a regular file, through a link (dotfiles), with a size
    /// limit. A FIFO there neither stalls nor counts.
    #[cfg(unix)]
    #[test]
    fn settings_are_read_safely() {
        let tmp = tempfile::tempdir().unwrap();
        let file = tmp.path().join("config");
        std::fs::write(&file, "sync_dir = \"/x\"\n").unwrap();
        assert_eq!(read_small_file(&file, 64).as_deref(), Some("sync_dir = \"/x\"\n"));
        assert_eq!(read_small_file(&file, 4), None, "too large");
        let link = tmp.path().join("link");
        std::os::unix::fs::symlink(&file, &link).unwrap();
        assert!(read_small_file(&link, 64).is_some(), "a dotfiles link is followed");
        assert_eq!(read_small_file(tmp.path(), 64), None, "a folder");
        let fifo = tmp.path().join("fifo");
        let name = std::ffi::CString::new(fifo.as_os_str().as_encoded_bytes()).unwrap();
        // SAFETY: `name` is a NUL-terminated path.
        assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
        assert_eq!(read_small_file(&fifo, 64), None, "a FIFO, without waiting for a writer");
        std::fs::write(tmp.path().join("binary"), [0xff, 0xfe]).unwrap();
        assert_eq!(read_small_file(&tmp.path().join("binary"), 64), None, "not UTF-8");
    }

    /// Nextcloud's and ownCloud's current clients name their journal after a hash.
    #[test]
    fn nextcloud_journals_with_a_hash_are_found() {
        for name in [
            ".sync_8a3f1b2c4d5e.db",
            ".sync_8A3F1B2C4D5E.db",
            ".sync_8a3f1b2c4d5e.db-wal",
            ".sync_8a3f1b2c4d5e.db-shm",
            "._sync_0123456789ab.db",
        ] {
            assert!(is_sync_journal(name), "{name}");
        }
        for name in [
            ".sync_.db",
            ".sync_notes.db",
            ".sync_8a3f1b2c4d5e.db.bak",
            ".sync_8a3f1b2c4d5e.sqlite",
            "sync_8a3f1b2c4d5e.db",
            ".sync_8a3f.db-journal-x",
            ".syncthing.tmp",
        ] {
            assert!(!is_sync_journal(name), "{name}");
        }
        let tmp = tempfile::tempdir().unwrap();
        for (folder, journal) in
            [("Nextcloud", ".sync_8a3f1b2c4d5e.db"), ("ownCloud", "._sync_0123456789ab.db"), ("Wal", ".sync_ab.db-wal")]
        {
            let root = tmp.path().join(folder);
            let inner = root.join("Work").join("Taxes");
            std::fs::create_dir_all(&inner).unwrap();
            assert_eq!(sync_service_with(&inner, &[], None, &none), None);
            std::fs::write(root.join(journal), b"").unwrap();
            assert_eq!(
                sync_service_with(&inner, &[], None, &none).as_deref(),
                Some("Nextcloud or ownCloud"),
                "{journal}"
            );
        }
        let plain = tmp.path().join("Plain");
        std::fs::create_dir_all(&plain).unwrap();
        std::fs::write(plain.join(".sync_notes.db"), b"").unwrap();
        assert_eq!(sync_service_with(&plain, &[], None, &none), None);
    }

    /// A link on the way into a sync folder counts: the folder is also checked with every
    /// link resolved, so the sync root above the link's target is found.
    #[cfg(unix)]
    #[test]
    fn a_link_into_a_sync_folder_is_found() {
        let tmp = tempfile::tempdir().unwrap();
        let synced = tmp.path().join("data").join("Sync");
        let work = synced.join("Projects").join("Work");
        std::fs::create_dir_all(work.join("Taxes")).unwrap();
        std::fs::create_dir(synced.join(".stfolder")).unwrap();
        let home = tmp.path().join("home");
        std::fs::create_dir(&home).unwrap();
        std::os::unix::fs::symlink(&work, home.join("Work")).unwrap();
        assert_eq!(sync_service_with(&home.join("Work"), &[], None, &none).as_deref(), Some("Syncthing"));
        assert_eq!(sync_service_with(&home.join("Work").join("Taxes"), &[], None, &none).as_deref(), Some("Syncthing"));
        // A link to the link.
        std::os::unix::fs::symlink(home.join("Work"), tmp.path().join("again")).unwrap();
        assert_eq!(sync_service_with(&tmp.path().join("again"), &[], None, &none).as_deref(), Some("Syncthing"));

        // Dropbox on macOS: `~/Dropbox` is a link into `~/Library/CloudStorage`, which has no
        // marker file.
        let cloud = home.join("Library").join("CloudStorage").join("Dropbox");
        std::fs::create_dir_all(cloud.join("Taxes")).unwrap();
        std::os::unix::fs::symlink(&cloud, home.join("Dropbox")).unwrap();
        assert_eq!(
            sync_service_with(&home.join("Dropbox").join("Taxes"), &[], None, &none).as_deref(),
            Some("Dropbox")
        );

        let elsewhere = tmp.path().join("Elsewhere");
        std::fs::create_dir(&elsewhere).unwrap();
        std::os::unix::fs::symlink(&elsewhere, home.join("Plain")).unwrap();
        assert_eq!(sync_service_with(&home.join("Plain"), &[], None, &none), None);
    }

    /// A folder whose real location can't be worked out, because a link on the way leads
    /// nowhere or in a circle, counts as synced. A folder that simply doesn't exist yet
    /// doesn't.
    #[cfg(unix)]
    #[test]
    fn a_link_that_cant_be_followed_counts_as_synced() {
        let tmp = tempfile::tempdir().unwrap();
        let (a, b) = (tmp.path().join("a"), tmp.path().join("b"));
        std::os::unix::fs::symlink(&b, &a).unwrap();
        std::os::unix::fs::symlink(&a, &b).unwrap();
        assert_eq!(sync_service_with(&a.join("Taxes"), &[], None, &none).as_deref(), Some(UNRESOLVED));
        let dangling = tmp.path().join("dangling");
        std::os::unix::fs::symlink(tmp.path().join("gone"), &dangling).unwrap();
        assert_eq!(sync_service_with(&dangling.join("Taxes"), &[], None, &none).as_deref(), Some(UNRESOLVED));
        assert_eq!(sync_service_with(&tmp.path().join("missing").join("Taxes"), &[], None, &none), None);
        assert_eq!(
            real_path(&tmp.path().join("missing").join("Taxes")),
            Some(real_path(tmp.path()).unwrap().join("missing").join("Taxes"))
        );
    }

    /// macOS: `/System/Volumes/Data/Users/…` is the same folder as `/Users/…` (a firmlink, not
    /// a link, so canonicalising doesn't change it), and the home folder may be typed in
    /// another case. The home folder and sync roots compare by device and inode.
    #[cfg(target_os = "macos")]
    #[test]
    fn other_spellings_of_the_home_folder_are_found_on_macos() {
        let tmp = tempfile::tempdir().unwrap();
        let base = std::fs::canonicalize(tmp.path()).unwrap();
        let home = base.join("someone");
        std::fs::create_dir_all(home.join("Desktop").join("Taxes")).unwrap();
        let desktop_on = |key: &str| Some(key == "FXICloudDriveDesktop");
        let firm = Path::new("/System/Volumes/Data").join(base.strip_prefix("/").unwrap());
        assert!(firm.join("someone").is_dir(), "{} must be the same folder", firm.display());
        let check = |dir: &Path| sync_service_with(dir, &[], Some(&home), &desktop_on);
        assert_eq!(check(&home.join("Desktop").join("Taxes")).as_deref(), Some("iCloud Drive"));
        assert_eq!(check(&firm.join("someone").join("Desktop").join("Taxes")).as_deref(), Some("iCloud Drive"));
        // Only on a volume that ignores case, as macOS's are unless formatted otherwise.
        let upper = PathBuf::from(home.to_string_lossy().to_uppercase());
        if upper.is_dir() {
            assert_eq!(check(&upper.join("DESKTOP").join("Taxes")).as_deref(), Some("iCloud Drive"));
        }
        // The home folder itself given in the other form.
        let firm_home = firm.join("someone");
        let check_firm = |dir: &Path| sync_service_with(dir, &[], Some(&firm_home), &desktop_on);
        assert_eq!(check_firm(&home.join("Desktop").join("Taxes")).as_deref(), Some("iCloud Drive"));
        assert_eq!(check_firm(&home.join("Projects")), None);

        let onedrive = home.join("OneDrive");
        std::fs::create_dir_all(onedrive.join("Team")).unwrap();
        let roots = vec![(onedrive.clone(), "OneDrive")];
        let firm_team = firm.join("someone").join("OneDrive").join("Team");
        assert_eq!(sync_service_with(&firm_team, &roots, None, &none).as_deref(), Some("OneDrive"));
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
            let junction = tmp.path().join("od-junction");
            crate::test_support::create_junction(&junction, &onedrive);
            assert_eq!(sync_service_with(&junction.join("Team"), &roots, None, &none).as_deref(), Some("OneDrive"));
            assert_eq!(folder_id(&junction), folder_id(&onedrive));
            assert_ne!(folder_id(&sibling), folder_id(&onedrive));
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
