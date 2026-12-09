//! Validating what the user selected for protection (plan section 6.2 step 1).
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use lockwell_core::error::is_network_error;
use lockwell_core::layout::{is_reserved_name, launcher_file_name};
use lockwell_core::{CancelToken, ErrorCode, ItemKind, LwError, LwResult, OperationId};
use lockwell_storage::fsx;
use lockwell_storage::names::check_portable_name;
use lockwell_storage::probe::{StorageCapabilities, probe_capabilities, require_safe_semantics};
use lockwell_storage::scan::{scan_file, scan_tree};
use lockwell_storage::space::{available_bytes, required_bytes_for_tree, shortfall_message};
use lockwell_storage::{Inventory, ScanIssue};

use crate::context::OpContext;
use crate::protect::OriginalPolicy;

/// Everything the protect dialog shows before asking for a password.
#[derive(Debug, Clone)]
pub struct ProtectPreflight {
    /// Absolute path of the selected folder or file (not resolved through links).
    pub source: PathBuf,
    pub parent: PathBuf,
    /// The selected item's name. Also the default launcher stem.
    pub name: String,
    pub kind: ItemKind,
    /// For a folder, its tree (`root` is the folder). For a file, a single entry named after
    /// the file whose `root` is the parent folder.
    pub inventory: Inventory,
    /// Accepted, documented metadata losses found by the scan (shown to the user).
    pub warnings: Vec<ScanIssue>,
    /// Extra bytes needed while source and ciphertext coexist.
    pub required_bytes: u64,
    pub available_bytes: u64,
    pub storage: StorageCapabilities,
    pub is_network: bool,
    /// The sync service that copies the parent folder to other devices, if one was found
    /// ([`lockwell_platform::sync_service`]). Claims can't keep 2 devices apart there while
    /// one is offline, so the user is told.
    pub sync_service: Option<String>,
}

/// Validate a folder selection without changing anything except a throwaway probe folder:
/// absolute path, real directory (not a link or reparse point), selectable (not a drive
/// root, system location or Lockwell folder), not a reserved name, not inside a reserved
/// data root, no nested protected items (`*.lwfolder`, `*.lwfile` or `.lockwell-data`
/// anywhere inside, refused in v1), the launcher name is free, scan has
/// no blocking issues, the parent passes the storage probe (`require_safe_semantics`) and
/// there is enough free space.
///
/// On Windows the selection is first expanded to its long name
/// ([`lockwell_platform::long_selection_path`]), so an 8.3 short name can't dodge the name
/// checks, and the preflight's `source`, `parent` and `name` are the long ones.
pub fn preflight_folder(ctx: &OpContext, source: &Path) -> LwResult<ProtectPreflight> {
    preflight(ctx, source, None, None, &CancelToken::new())
}

pub(crate) fn preflight(
    ctx: &OpContext,
    source: &Path,
    stem: Option<&str>,
    original: Option<OriginalPolicy>,
    cancel: &CancelToken,
) -> LwResult<ProtectPreflight> {
    let source = &lockwell_platform::long_selection_path(source)?;
    let (parent, name) = check_selection(ctx, source, stem, ItemKind::Directory, cancel)?;
    // A final-component no-follow check alone would miss junctions in an ancestor.
    check_directory_chain(source)?;
    let mut report = scan_tree(source, &ctx.scan_policy, cancel)?;
    if original != Some(OriginalPolicy::Delete) {
        // During interactive preflight the user hasn't necessarily chosen a cleanup policy.
        // Report cleanup-only problems so they can still choose to keep the original.
        if original.is_none() {
            report
                .inventory
                .warnings
                .extend(report.blocking.iter().filter(|issue| only_blocks_cleanup(issue)).cloned());
        }
        report.blocking.retain(|issue| !only_blocks_cleanup(issue));
    }
    let inventory = report.into_inventory()?;
    if inventory.entries.iter().any(|entry| entry.rel.0.iter().any(|name| is_protected_name(name))) {
        return Err(invalid("the selected folder contains a protected or reserved item"));
    }
    finish_preflight(source, parent, name, ItemKind::Directory, inventory)
}

pub(crate) fn only_blocks_cleanup(issue: &ScanIssue) -> bool {
    matches!(issue, ScanIssue::CantDelete { rel, why }
        if rel != "." || *why == lockwell_storage::scan::DeleteBlocker::FolderNotWritable)
}

/// Validate a file selection without changing anything except a throwaway probe folder
/// (plan section 10): absolute path, a regular file (not a link, junction, reparse point,
/// cloud placeholder or special file, and no more than 1 hard link), no alternate data
/// stream or extended attribute except `Zone.Identifier` (a warning), a portable name that
/// isn't reserved and isn't a launcher, selectable, not on an unlocked Lockwell drive and not
/// inside a reserved data root (no protected files inside protected items in v1), the
/// launcher name `<name>.lwfile` is free, the parent passes the storage probe and there is
/// enough free space. Short names are expanded first, as for [`preflight_folder`].
pub fn preflight_file(ctx: &OpContext, source: &Path) -> LwResult<ProtectPreflight> {
    preflight_file_with(ctx, source, None, &CancelToken::new())
}

pub(crate) fn preflight_file_with(
    ctx: &OpContext,
    source: &Path,
    stem: Option<&str>,
    cancel: &CancelToken,
) -> LwResult<ProtectPreflight> {
    let source = &lockwell_platform::long_selection_path(source)?;
    let (parent, name) = check_selection(ctx, source, stem, ItemKind::File, cancel)?;
    check_directory_chain(parent)?;
    let inventory = scan_file(source, &ctx.scan_policy, cancel)?.into_inventory()?;
    if crate::item_meta::FileItem::new(name, 0).is_err() {
        return Err(invalid("the file name can't be kept inside a protected file"));
    }
    finish_preflight(source, parent, name, ItemKind::File, inventory)
}

/// The checks every selection gets before its content is scanned. Returns the parent and
/// the name.
fn check_selection<'p>(
    ctx: &OpContext,
    source: &'p Path,
    stem: Option<&str>,
    kind: ItemKind,
    cancel: &CancelToken,
) -> LwResult<(&'p Path, &'p str)> {
    cancel.check()?;
    let what = match kind {
        ItemKind::Directory => "folder",
        ItemKind::File => "file",
    };
    ctx.platform.check_selectable(source)?;
    let parent = source.parent().ok_or_else(|| invalid(&format!("select a {what} with a parent directory")))?;
    let name = source
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| invalid(&format!("select a {what} with a Unicode name")))?;
    if !source.is_absolute() || is_protected_name(name) {
        return Err(invalid(&format!("select an ordinary {what} using its absolute path")));
    }
    for component in source.components() {
        if let std::path::Component::Normal(part) = component
            && part.to_str().is_none_or(is_protected_name)
        {
            return Err(invalid("the selection is inside a protected or reserved location"));
        }
    }
    refuse_lockwell_drive(source)?;
    check_portable_name(name).map_err(|_| invalid(&format!("the {what} name isn't portable")))?;
    let stem = stem.unwrap_or(name);
    let launch_name = launcher_file_name(stem, kind);
    check_portable_name(stem).map_err(|_| invalid("the launcher name isn't portable"))?;
    lockwell_descriptor::classify(&parent.join(&launch_name))?;
    require_absent(&parent.join(launch_name))?;
    Ok((parent, name))
}

/// The storage probe and the space check, shared by folders and files.
fn finish_preflight(
    source: &Path,
    parent: &Path,
    name: &str,
    kind: ItemKind,
    inventory: Inventory,
) -> LwResult<ProtectPreflight> {
    let storage = probe_capabilities(parent, OperationId::new_random())?;
    require_safe_semantics(&storage)?;
    let required_bytes = required_bytes_for_tree(parent, inventory.bytes, inventory.files, inventory.dirs);
    let available_bytes =
        available_bytes(parent).map_err(|e| fsx::map_io_error(ErrorCode::UnsupportedFs, "checking free space", &e))?;
    if available_bytes < required_bytes {
        let action = if kind == ItemKind::File {
            "protecting this file"
        } else {
            "protecting this folder"
        };
        return Err(LwError::new(
            ErrorCode::InsufficientSpace,
            shortfall_message(action, required_bytes, available_bytes),
        ));
    }
    Ok(ProtectPreflight {
        source: source.to_path_buf(),
        parent: parent.to_path_buf(),
        name: name.into(),
        kind,
        warnings: inventory.warnings.clone(),
        inventory,
        required_bytes,
        available_bytes,
        is_network: storage.is_network,
        storage,
        sync_service: lockwell_platform::sync_service(parent),
    })
}

/// `INVALID_SELECTION` when `path` lives on an unlocked Lockwell drive (Windows: the volume
/// label every item is mounted with). Protected items inside protected items aren't
/// supported in v1. On macOS and Linux the mounts are folders under Lockwell's own mount
/// root, which [`crate::PlatformHooks::check_selectable`] refuses. See
/// [`lockwell_drive_decision`] for what happens when the label can't be read.
pub(crate) fn refuse_lockwell_drive(path: &Path) -> LwResult<()> {
    lockwell_drive_decision(DriveLocation::of(path), fsx::volume_label(path))
}

/// Where the volume that holds a selection lives, for [`lockwell_drive_decision`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DriveLocation {
    /// A local drive, or a drive whose type can't be read (so the check fails closed).
    Local,
    /// A drive letter mapped to a network share (Windows `DRIVE_REMOTE`).
    MappedNetwork,
    /// A UNC path such as `\\server\share\folder`, in any of its spellings.
    Unc,
}

impl DriveLocation {
    /// A UNC path is recognised from the path alone. A drive letter is asked for its drive
    /// type, which doesn't read from the share itself. An error there counts as local.
    pub(crate) fn of(path: &Path) -> DriveLocation {
        if let Some(std::path::Component::Prefix(prefix)) = path.components().next()
            && matches!(prefix.kind(), std::path::Prefix::UNC(..) | std::path::Prefix::VerbatimUNC(..))
        {
            return DriveLocation::Unc;
        }
        match fsx::is_network_path(path) {
            Ok(true) => DriveLocation::MappedNetwork,
            Ok(false) | Err(_) => DriveLocation::Local,
        }
    }
}

/// The volume label decision, kept pure so every case has a unit test.
///
/// - The label `Lockwell` gives `INVALID_SELECTION` wherever it's read.
/// - Any other label (or none, on macOS and Linux) is allowed.
/// - On a local drive an unreadable label fails closed: a volume that can't be reached
///   gives `NETWORK_UNAVAILABLE`, a refused read `PERMISSION_DENIED` and any other failure
///   `UNSUPPORTED_FS`. A local drive can be an unlocked Lockwell drive, and Lockwell can't
///   tell without the label.
/// - On a mapped network drive or a UNC path an unreadable label is allowed. Many shares
///   don't answer the label query for their root (for example when the user may only read
///   a subfolder). Lockwell itself only mounts local drives, because the worker refuses the
///   network mount provider, so a share can't be one of its own unlocked drives. A share
///   that really can't be reached fails later, in the scan and the storage probe.
pub(crate) fn lockwell_drive_decision(location: DriveLocation, label: std::io::Result<Option<String>>) -> LwResult<()> {
    match (label, location) {
        (Ok(Some(label)), _) if label == crate::session::VOLUME_NAME => Err(invalid(
            "items on an unlocked Lockwell drive can't be protected. Protect them outside it, or lock it and choose another place",
        )),
        (Ok(_), _) => Ok(()),
        (Err(_), DriveLocation::MappedNetwork | DriveLocation::Unc) => Ok(()),
        (Err(error), DriveLocation::Local) if is_network_error(&error) => {
            Err(LwError::from_io(ErrorCode::NetworkUnavailable, "checking the drive", &error))
        }
        (Err(error), DriveLocation::Local) => Err(LwError::from_io(
            ErrorCode::UnsupportedFs,
            "Lockwell can't check which drive holds the item, so it can't protect it there",
            &error,
        )),
    }
}

/// `Ok(())` when `path` and every directory above it are real directories, checked without
/// following links: a junction, symlink or other reparse point anywhere on the way gives
/// `PATH_UNSAFE`. See [`directory_chain`] for which directories are checked.
pub(crate) fn check_directory_chain(path: &Path) -> LwResult<()> {
    for dir in directory_chain(path)? {
        fsx::ensure_real_dir(dir)?;
    }
    Ok(())
}

/// The directories [`check_directory_chain`] checks, from the root down to `path` itself.
///
/// The root is the first ancestor that has one: `/`, a drive root such as `C:\` or a mapped
/// drive `Z:\`, or a share root such as `\\server\share\` (also in its `//server/share/`
/// and `\\?\UNC\server\share\` forms). The server part of a UNC path alone (`\\server`)
/// isn't a directory and is never in the list, so SMB shares work.
///
/// Lexical traversal (`.` or `..` anywhere) and relative paths are refused with
/// `PATH_UNSAFE` before anything is inspected through them.
fn directory_chain(path: &Path) -> LwResult<Vec<&Path>> {
    let raw = path.to_str().ok_or_else(|| invalid("the path must be Unicode"))?;
    if !path.is_absolute() || raw.split(['/', '\\']).any(|part| matches!(part, "." | "..")) {
        return Err(LwError::new(ErrorCode::PathUnsafe, "use an absolute path without traversal"));
    }
    let mut chain: Vec<&Path> = path.ancestors().filter(|dir| dir.has_root()).collect();
    chain.reverse();
    Ok(chain)
}

/// Map a failed create, rename, remove or flush. A network failure gives
/// `WRITE_OUTCOME_UNKNOWN`: the step may have reached remote storage, and
/// [`fsx::map_io_error`] alone would say `NETWORK_UNAVAILABLE`, which reads as "nothing
/// changed". Anything else maps through [`fsx::map_io_error`] with `fallback`.
pub(crate) fn write_error(fallback: ErrorCode, context: &str, err: &std::io::Error) -> LwError {
    let mut error = fsx::map_io_error(fallback, context, err);
    if is_network_error(err) {
        error.code = ErrorCode::WriteOutcomeUnknown;
    }
    error
}

/// True when `root` is a real directory that holds no data: only real subdirectories
/// (checked without following links, to a small depth and entry count) and, at most, the
/// regular files listed in `allowed` (full paths, for example an app-owned temp file).
/// A link, reparse point, special file or any other file gives `false`.
///
/// Recovery uses it to recognise an app folder that was created but never got its marker.
/// Such a folder can be removed without losing anything.
pub(crate) fn holds_no_data(root: &Path, allowed: &[PathBuf]) -> LwResult<bool> {
    const MAX_ENTRIES: usize = 64;
    const MAX_DEPTH: usize = 4;
    let inspect = |path: &Path| {
        fsx::lstat(path).map_err(|e| fsx::map_io_error(ErrorCode::PathUnsafe, "inspecting an app folder", &e))
    };
    if inspect(root)?.entry_type != fsx::EntryType::Dir {
        return Ok(false);
    }
    let mut pending = vec![(root.to_path_buf(), 0usize)];
    let mut entries = 0usize;
    while let Some((dir, depth)) = pending.pop() {
        let listing = std::fs::read_dir(&dir)
            .map_err(|e| fsx::map_io_error(ErrorCode::PathUnsafe, "listing an app folder", &e))?;
        for entry in listing {
            let path = entry.map_err(|e| fsx::map_io_error(ErrorCode::PathUnsafe, "listing an app folder", &e))?.path();
            entries += 1;
            if entries > MAX_ENTRIES {
                return Ok(false);
            }
            match inspect(&path)?.entry_type {
                fsx::EntryType::Dir if depth < MAX_DEPTH => pending.push((path, depth + 1)),
                fsx::EntryType::File if allowed.contains(&path) => {}
                _ => return Ok(false),
            }
        }
    }
    Ok(true)
}

pub(crate) fn exists(path: &Path) -> LwResult<bool> {
    match fsx::lstat(path) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == ErrorKind::NotFound && !is_network_error(&e) => Ok(false),
        Err(e) => Err(fsx::map_io_error(ErrorCode::PathUnsafe, "checking a workflow path", &e)),
    }
}

pub(crate) fn require_absent(path: &Path) -> LwResult<()> {
    if exists(path)? {
        return Err(LwError::new(ErrorCode::DestinationExists, format!("{} already exists", path.display())));
    }
    Ok(())
}

fn is_protected_name(name: &str) -> bool {
    let folded = name.to_ascii_lowercase();
    is_reserved_name(name) || folded.ends_with(".lwfolder") || folded.ends_with(".lwfile")
}

fn invalid(message: &str) -> LwError {
    LwError::new(ErrorCode::InvalidSelection, message)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn chain(path: &str) -> Vec<String> {
        directory_chain(Path::new(path))
            .unwrap_or_else(|e| panic!("{path}: {e}"))
            .into_iter()
            .map(|dir| dir.display().to_string())
            .collect()
    }

    #[cfg(windows)]
    #[test]
    fn chain_starts_at_the_share_or_drive_root() {
        assert_eq!(
            chain(r"\\nas\Shared\Team\Personal"),
            [r"\\nas\Shared\", r"\\nas\Shared\Team", r"\\nas\Shared\Team\Personal"]
        );
        assert_eq!(chain(r"\\100.64.0.7\Base\Personal"), [r"\\100.64.0.7\Base\", r"\\100.64.0.7\Base\Personal"]);
        assert_eq!(chain(r"\\nas\Shared"), [r"\\nas\Shared"]);
        assert_eq!(chain(r"\\?\UNC\nas\Shared\Personal"), [r"\\?\UNC\nas\Shared\", r"\\?\UNC\nas\Shared\Personal"]);
        assert_eq!(chain(r"Z:\Shared\Personal"), [r"Z:\", r"Z:\Shared", r"Z:\Shared\Personal"]);
        assert_eq!(chain(r"Z:\"), [r"Z:\"]);
        let forward = chain("//nas/Shared/Personal");
        assert_eq!(forward.len(), 2, "{forward:?}");
        assert!(forward[1].ends_with("Personal"), "{forward:?}");
        for path in [r"\\nas\Shared\Team\Personal", r"\\?\UNC\nas\Shared\Personal", "//nas/Shared/Personal"] {
            for dir in directory_chain(Path::new(path)).unwrap() {
                // The server alone isn't a directory and must never be inspected.
                let components: Vec<_> = dir.components().collect();
                assert!(matches!(components.first(), Some(std::path::Component::Prefix(_))), "{path}");
                assert!(matches!(components.get(1), Some(std::path::Component::RootDir)) || components.len() == 1);
            }
        }
    }

    #[cfg(windows)]
    #[test]
    fn chain_refuses_traversal_and_relative_forms() {
        for bad in [
            r"\\nas\Shared\..\Other",
            r"\\nas\Shared\.\Personal",
            r"Z:\Shared\..\Windows",
            r"Shared\Personal",
            r"Z:Shared",
            r"\Shared\Personal",
            r"\\.\C:\Shared",
        ] {
            assert_eq!(directory_chain(Path::new(bad)).unwrap_err().code, ErrorCode::PathUnsafe, "{bad}");
        }
    }

    fn label_unsupported() -> std::io::Result<Option<String>> {
        Err(std::io::Error::from(ErrorKind::Unsupported))
    }

    fn label_denied() -> std::io::Result<Option<String>> {
        Err(std::io::Error::from(ErrorKind::PermissionDenied))
    }

    fn label_unreachable() -> std::io::Result<Option<String>> {
        Err(std::io::Error::from(ErrorKind::TimedOut))
    }

    fn decision_code(location: DriveLocation, label: std::io::Result<Option<String>>) -> Option<ErrorCode> {
        lockwell_drive_decision(location, label).err().map(|error| error.code)
    }

    #[test]
    fn a_readable_label_on_a_local_drive_is_allowed() {
        assert_eq!(decision_code(DriveLocation::Local, Ok(Some("Data".into()))), None);
        assert_eq!(decision_code(DriveLocation::Local, Ok(Some(String::new()))), None);
        assert_eq!(decision_code(DriveLocation::Local, Ok(None)), None);
        // Only the exact label counts.
        assert_eq!(decision_code(DriveLocation::Local, Ok(Some("Lockwell backup".into()))), None);
    }

    #[test]
    fn an_unreadable_label_on_a_local_drive_fails_closed() {
        assert_eq!(decision_code(DriveLocation::Local, label_unsupported()), Some(ErrorCode::UnsupportedFs));
        assert_eq!(decision_code(DriveLocation::Local, label_denied()), Some(ErrorCode::PermissionDenied));
        assert_eq!(decision_code(DriveLocation::Local, label_unreachable()), Some(ErrorCode::NetworkUnavailable));
    }

    #[test]
    fn an_unreadable_label_on_a_mapped_network_drive_is_allowed() {
        assert_eq!(decision_code(DriveLocation::MappedNetwork, label_unsupported()), None);
        assert_eq!(decision_code(DriveLocation::MappedNetwork, label_denied()), None);
        assert_eq!(decision_code(DriveLocation::MappedNetwork, label_unreachable()), None);
        assert_eq!(decision_code(DriveLocation::MappedNetwork, Ok(Some("NAS".into()))), None);
    }

    #[test]
    fn an_unreadable_label_on_a_unc_path_is_allowed() {
        assert_eq!(decision_code(DriveLocation::Unc, label_unsupported()), None);
        assert_eq!(decision_code(DriveLocation::Unc, label_denied()), None);
        assert_eq!(decision_code(DriveLocation::Unc, label_unreachable()), None);
        assert_eq!(decision_code(DriveLocation::Unc, Ok(None)), None);
    }

    #[test]
    fn the_lockwell_label_is_refused_wherever_it_is_read() {
        for location in [DriveLocation::Local, DriveLocation::MappedNetwork, DriveLocation::Unc] {
            assert_eq!(
                decision_code(location, Ok(Some(crate::session::VOLUME_NAME.into()))),
                Some(ErrorCode::InvalidSelection),
                "{location:?}"
            );
        }
    }

    #[cfg(windows)]
    #[test]
    fn unc_paths_are_classified_from_the_path_alone() {
        // No share here exists: the classification never reaches the network.
        for path in [
            r"\\nas.invalid\Shared\Team",
            r"\\?\UNC\nas.invalid\Shared\Team",
            "//nas.invalid/Shared/Team",
            r"\\192.0.2.7\Base\Personal",
        ] {
            assert_eq!(DriveLocation::of(Path::new(path)), DriveLocation::Unc, "{path}");
        }
    }

    #[test]
    fn a_temp_folder_is_on_a_local_drive() {
        let tmp = tempfile::tempdir().unwrap();
        assert_eq!(DriveLocation::of(tmp.path()), DriveLocation::Local);
    }

    #[cfg(unix)]
    #[test]
    fn chain_starts_at_the_root() {
        assert_eq!(chain("/mnt/nas/Shared"), ["/", "/mnt", "/mnt/nas", "/mnt/nas/Shared"]);
        assert_eq!(chain("/Volumes/Shared/Personal"), ["/", "/Volumes", "/Volumes/Shared", "/Volumes/Shared/Personal"]);
        for bad in ["mnt/nas", "/mnt/../etc", "/mnt/./nas"] {
            assert_eq!(directory_chain(Path::new(bad)).unwrap_err().code, ErrorCode::PathUnsafe, "{bad}");
        }
    }

    fn dir_link(link: &Path, target: &Path) {
        #[cfg(unix)]
        std::os::unix::fs::symlink(target, link).unwrap();
        #[cfg(windows)]
        {
            let status = std::process::Command::new("cmd")
                .args(["/c", "mklink", "/J"])
                .arg(link)
                .arg(target)
                .stdout(std::process::Stdio::null())
                .status()
                .expect("run mklink");
            assert!(status.success(), "mklink /J failed");
        }
    }

    fn real_root(tmp: &tempfile::TempDir) -> PathBuf {
        #[cfg(unix)]
        return std::fs::canonicalize(tmp.path()).unwrap();
        #[cfg(not(unix))]
        lockwell_platform::long_selection_path(tmp.path()).unwrap()
    }

    #[test]
    fn a_link_anywhere_on_the_way_is_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let root = real_root(&tmp);
        let real = root.join("real");
        std::fs::create_dir_all(real.join("inner")).unwrap();
        check_directory_chain(&real.join("inner")).unwrap();
        dir_link(&root.join("link"), &real);
        for path in [root.join("link"), root.join("link").join("inner")] {
            assert_eq!(check_directory_chain(&path).unwrap_err().code, ErrorCode::PathUnsafe, "{}", path.display());
        }
    }

    /// The same walk on a real UNC path: this machine's own administrative share pointing
    /// at a temp folder. Read only. Skipped when that share isn't reachable.
    #[cfg(windows)]
    #[test]
    fn chain_works_on_a_real_share() {
        let tmp = tempfile::tempdir().unwrap();
        let local = tmp.path().join("Shared folder");
        std::fs::create_dir(&local).unwrap();
        let text = local.to_str().unwrap();
        let Some(rest) = text.strip_prefix(r"C:\") else {
            println!("SKIPPED: the temp folder isn't on drive C");
            return;
        };
        let share_root = Path::new(r"\\localhost\C$\");
        if !fsx::lstat(share_root).is_ok_and(|info| info.entry_type == fsx::EntryType::Dir) {
            println!("SKIPPED: \\\\localhost\\C$ isn't reachable here");
            return;
        }
        let unc = share_root.join(rest);
        check_directory_chain(&unc).unwrap();
        assert!(exists(&unc).unwrap());
        assert!(!exists(&unc.join("missing")).unwrap());
    }

    /// A context for preflights, which never start an engine.
    #[cfg(any(windows, target_os = "macos"))]
    fn preflight_context(app: &Path) -> OpContext {
        use std::sync::Arc;

        struct NoEngine;
        impl crate::context::EngineFactory for NoEngine {
            fn spawn(&self) -> LwResult<Box<dyn lockwell_engine_api::VaultEngine>> {
                Err(LwError::internal("a preflight never starts an engine"))
            }
        }

        OpContext {
            engines: Arc::new(NoEngine),
            journal: crate::journal::Journal::open(&app.join("journal")).unwrap(),
            platform: Arc::new(crate::context::FakePlatform::new(&app.join("mounts"))),
            faults: Arc::new(crate::context::NoFaults),
            scan_policy: Default::default(),
            device_label: None,
        }
    }

    /// macOS puts "everyone deny delete" on the home folder's Documents (and Desktop and
    /// the others), so selecting that folder itself fails at once with a message that says
    /// to protect a folder inside it, before anything in it is read or anything is written.
    #[cfg(target_os = "macos")]
    #[test]
    fn the_home_folders_macos_protects_are_refused_at_once() {
        let Some(documents) = std::env::var_os("HOME").map(|home| PathBuf::from(home).join("Documents")) else {
            println!("SKIPPED: no HOME");
            return;
        };
        let listing = std::process::Command::new("/bin/ls").arg("-lde").arg(&documents).output();
        if !listing.is_ok_and(|o| String::from_utf8_lossy(&o.stdout).contains("everyone deny delete")) {
            println!("SKIPPED: {} has no deny entry here", documents.display());
            return;
        }
        let tmp = tempfile::tempdir().unwrap();
        let ctx = preflight_context(&tmp.path().join("app"));
        let err = preflight_folder(&ctx, &documents).unwrap_err();
        assert_eq!(err.code, ErrorCode::PermissionDenied, "{}", err.message);
        assert!(err.message.contains("protect a folder inside it instead"), "{}", err.message);
    }

    /// An 8.3 short name (`PERSON~1.LWF`, `LOCKWE~1`) can't dodge the launcher and reserved
    /// name checks, and an ordinary file selected by its short name keeps its long name.
    #[cfg(windows)]
    #[test]
    fn short_names_are_expanded_before_the_name_checks() {
        use std::os::windows::process::CommandExt;

        let tmp = tempfile::tempdir().unwrap();
        let share = tmp.path().join("share");
        std::fs::create_dir_all(share.join(lockwell_core::layout::RESERVED_DATA_DIR)).unwrap();
        let ctx = preflight_context(&tmp.path().join("app"));
        let launcher = share.join("Personal.lwfile");
        let inside = share.join(lockwell_core::layout::RESERVED_DATA_DIR).join("inside.txt");
        let report = share.join("Quarterly report.pdf");
        for file in [&launcher, &inside, &report] {
            std::fs::write(file, b"x").unwrap();
        }
        // cmd's `%~sI` gives the short form of every part of a path.
        let short = |path: &Path| {
            let out = std::process::Command::new("cmd")
                .raw_arg(format!("/c for %I in (\"{}\") do @echo %~sI", path.display()))
                .output()
                .unwrap();
            PathBuf::from(String::from_utf8_lossy(&out.stdout).trim())
        };
        let short_launcher = short(&launcher);
        if short_launcher.file_name() == launcher.file_name() || !short_launcher.is_absolute() {
            println!("SKIPPED: this volume makes no short names ({})", short_launcher.display());
            return;
        }
        let code = |path: &Path| preflight_file(&ctx, path).unwrap_err().code;
        assert_eq!(code(&short_launcher), ErrorCode::InvalidSelection, "{}", short_launcher.display());
        assert_eq!(code(&short(&inside)), ErrorCode::InvalidSelection, "inside the data root");
        let found = preflight_file(&ctx, &short(&report)).unwrap();
        assert_eq!(found.name, "Quarterly report.pdf");
        assert_eq!(found.source.file_name(), report.file_name());
    }

    #[test]
    fn write_errors_on_a_network_are_outcome_unknown() {
        let lost = std::io::Error::from(std::io::ErrorKind::ConnectionReset);
        assert_eq!(write_error(ErrorCode::Internal, "renaming", &lost).code, ErrorCode::WriteOutcomeUnknown);
        // Without the override the same failure reads as "nothing changed".
        assert_eq!(
            fsx::map_io_error(ErrorCode::WriteOutcomeUnknown, "renaming", &lost).code,
            ErrorCode::NetworkUnavailable
        );
        #[cfg(windows)]
        {
            let netname_deleted = std::io::Error::from_raw_os_error(64);
            assert_eq!(write_error(ErrorCode::Internal, "x", &netname_deleted).code, ErrorCode::WriteOutcomeUnknown);
        }
        let denied = std::io::Error::from(std::io::ErrorKind::PermissionDenied);
        assert_eq!(write_error(ErrorCode::Internal, "x", &denied).code, ErrorCode::PermissionDenied);
        let other = std::io::Error::other("unclassified");
        assert_eq!(write_error(ErrorCode::WriteOutcomeUnknown, "x", &other).code, ErrorCode::WriteOutcomeUnknown);
    }

    #[test]
    fn only_empty_app_folders_hold_no_data() {
        let tmp = tempfile::tempdir().unwrap();
        let root = real_root(&tmp).join("stage");
        std::fs::create_dir_all(root.join("coordination")).unwrap();
        assert!(holds_no_data(&root, &[]).unwrap());
        let temp = root.join("coordination").join("allowed.tmp");
        std::fs::write(&temp, b"{}").unwrap();
        assert!(!holds_no_data(&root, &[]).unwrap());
        assert!(holds_no_data(&root, std::slice::from_ref(&temp)).unwrap());
        std::fs::write(root.join("data.bin"), b"x").unwrap();
        assert!(!holds_no_data(&root, std::slice::from_ref(&temp)).unwrap());
        std::fs::remove_file(root.join("data.bin")).unwrap();
        let elsewhere = real_root(&tmp).join("elsewhere");
        std::fs::create_dir(&elsewhere).unwrap();
        dir_link(&root.join("link"), &elsewhere);
        assert!(!holds_no_data(&root, std::slice::from_ref(&temp)).unwrap(), "a link is never treated as empty");
    }
}
