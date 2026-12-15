//! Unlock into a mounted view and lock again (plan sections 6.3 and 6.4).
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use lockwell_coordinator::{self as coordination, ClaimIds, ClaimPurpose, ClaimStatus, HeldClaim, TxnMarker};
use lockwell_core::secret::validate_existing_password;
use lockwell_core::{AccessMode, EngineVaultId, ErrorCode, ItemKind, LwError, LwResult, PackageId, Secret, SessionId};
use lockwell_descriptor::ResolvedPackage;
use lockwell_engine_api::{
    CloseReport, FILE_CONTENT_DIR, MountActivity, MountTarget, TreeEntryKind, UnmountOutcome, VaultEngine, VaultHandle,
};

use crate::context::OpContext;
use crate::item_meta::read_file_item;
use crate::protect::authenticate;
use crate::selection::check_directory_chain;

/// The volume label every unlocked item is mounted with. The controller's stale claim check
/// (`lockwell_controller::mounts`) tells Lockwell drives apart from other drives by it.
pub const VOLUME_NAME: &str = "Lockwell";

/// What a double-click needs to know before showing the password prompt. Read-only.
#[derive(Debug, Clone)]
pub struct ItemStatus {
    pub launcher: PathBuf,
    pub display_name: String,
    pub kind: ItemKind,
    pub package_id: PackageId,
    pub engine_vault_id: EngineVaultId,
    pub claim: ClaimStatus,
    /// An incomplete operation from any client (shared marker).
    pub pending_operation: Option<TxnMarker>,
    /// This computer's journal has no record of `pending_operation`: it can't be recovered here,
    /// only cleared ([`crate::stale_claim`]).
    pub pending_elsewhere: bool,
    /// This computer made the claim: its device label is this one's.
    pub claim_is_ours: bool,
    /// The item has a password reminder ([`crate::reminder`]).
    pub has_reminder: bool,
    /// The sync service that copies the item's folder to other devices, if one was found
    /// ([`lockwell_platform::sync_service`]).
    pub sync_service: Option<String>,
}

/// Load and check a launcher without a password: descriptor, payload presence, claim and
/// shared marker. Errors use the plan's codes (`INVALID_DESCRIPTOR`, `PAYLOAD_MISSING`,
/// `PATH_UNSAFE`, `NETWORK_UNAVAILABLE`, ...).
pub fn inspect_item(ctx: &OpContext, launcher: &Path) -> LwResult<ItemStatus> {
    let item = resolve_item(launcher)?;
    let clear = recover_claim_command(&item.launcher.path);
    let claim = coordination::inspect(&item.layout.coordination_dir)?;
    let pending_operation = coordination::read_txn_marker(&item.layout.coordination_dir).map_err(|mut error| {
        if error.code == ErrorCode::RecoveryRequired {
            error
                .message
                .push_str(&format!(". If no device is changing this item, clear the damaged marker with {clear}"));
        }
        error
    })?;
    let pending_elsewhere = match &pending_operation {
        Some(marker) => !crate::stale_claim::known_here(ctx, marker.operation_id, item.descriptor.package_id)?,
        None => false,
    };
    Ok(ItemStatus {
        launcher: item.launcher.path,
        display_name: item.launcher.display_name,
        kind: item.descriptor.kind,
        package_id: item.descriptor.package_id,
        engine_vault_id: item.descriptor.engine_vault_id,
        claim_is_ours: made_here(ctx, &claim),
        claim,
        pending_operation,
        pending_elsewhere,
        has_reminder: crate::reminder::read_reminder(&item.layout.package_dir).is_some(),
        sync_service: lockwell_platform::sync_service(&item.launcher.parent),
    })
}

/// True when this computer made `claim`: it carries this computer's device label. A label is
/// the computer's name, so 2 computers with the same name can't be told apart. It only
/// changes what the user is told, never what is allowed.
pub fn made_here(ctx: &OpContext, claim: &ClaimStatus) -> bool {
    matches!(claim, ClaimStatus::Held(info) if info.device_label.is_some() && info.device_label == ctx.device_label)
}

/// Plan 6.3 step 2: check that a local mount provider is available before anyone is asked
/// for a password. Starts a worker, reads what it supports and stops it again. Nothing is
/// authenticated or mounted. `DEPENDENCY_MISSING` when there's no provider, or the error
/// that kept the worker from starting.
pub fn check_mount_provider(ctx: &OpContext) -> LwResult<()> {
    let mut engine = ctx.engines.spawn()?;
    let info = engine.hello();
    if let Err(error) = engine.shutdown() {
        tracing::warn!(code = %error.code, "the engine didn't stop cleanly after the mount provider check");
    }
    if !info?.capabilities.mount {
        return Err(no_mount_provider());
    }
    Ok(())
}

fn no_mount_provider() -> LwError {
    LwError::new(
        ErrorCode::DependencyMissing,
        format!("no supported local mount provider is available. {}", lockwell_core::error::MOUNT_PROVIDER_NEEDED),
    )
}

pub(crate) fn resolve_item(launcher: &Path) -> LwResult<ResolvedPackage> {
    let classified = lockwell_descriptor::classify(launcher)?;
    check_directory_chain(&classified.parent)?;
    lockwell_descriptor::load(&classified.path).map_err(|error| {
        if error.code != ErrorCode::PayloadMissing {
            return error;
        }
        // A remove protection that stopped may have moved the package aside. It's still whole.
        match aside_of(&classified.path) {
            Some((place, marker)) => LwError::new(
                ErrorCode::RecoveryRequired,
                format!(
                    "a remove protection of this item didn't finish (operation {}) and had moved its encrypted copy \
                     to {}. Finish it on the computer that started it, with lockwell pending and lockwell recover. If \
                     that computer is gone, put the copy back with {}",
                    marker.operation_id,
                    place.display(),
                    recover_claim_command(&classified.path)
                ),
            ),
            None => error,
        }
    })
}

fn aside_of(launcher: &Path) -> Option<(PathBuf, TxnMarker)> {
    let (launcher, descriptor) = lockwell_descriptor::read_launcher(launcher).ok()?;
    let layout = lockwell_core::PackageLayout::new(&launcher.parent, descriptor.package_id);
    let (aside, marker) = crate::stale_claim::find_aside(&layout, descriptor.package_id).ok()??;
    Some((aside.package_dir, marker))
}

pub struct UnlockRequest {
    pub launcher: PathBuf,
    pub password: Secret,
    pub mode: AccessMode,
    /// Open the item once the mount is ready: a folder in the file manager, a protected file
    /// with its default app (a program or script, or a file that isn't there, shows its
    /// unlocked folder instead). False never starts anything (the CLI's `--no-launch`).
    pub open_file_manager: bool,
}

/// A live unlock session. Owns the worker, the vault handle, the claim and the mount
/// location. Dropping it without [`lock`] leaves the claim in place on purpose (a crash
/// must not release it). The controller keeps these in its session registry.
pub struct UnlockedSession {
    pub session_id: SessionId,
    pub package_id: PackageId,
    pub engine_vault_id: EngineVaultId,
    pub launcher: PathBuf,
    pub display_name: String,
    /// What the item is. A protected file's mount shows only its `content/` folder.
    pub kind: ItemKind,
    pub mount_point: PathBuf,
    /// A protected file: the path of the file on the mount (`<mount point>/<original name>`)
    /// when the vault's metadata names it and it is a regular file there. `None` for a folder,
    /// or when the file isn't there any more (renamed or deleted through the mount): the
    /// mount still shows everything else.
    pub primary_file: Option<PathBuf>,
    /// A message for the user about how the item was opened, for example that a program
    /// wasn't started and its folder was shown instead. `None` when there's nothing to say.
    pub notice: Option<String>,
    pub mode: AccessMode,
    pub unlocked_at: SystemTime,
    pub(crate) engine: Option<Box<dyn VaultEngine>>,
    pub(crate) handle: Option<VaultHandle>,
    pub(crate) claim: Option<HeldClaim>,
    pub(crate) target: MountTarget,
    shutdown_uncertain: bool,
    /// Files whose last changes didn't reach storage, from the clean unmount of an earlier
    /// lock attempt that stopped later on.
    failed_writes: u64,
}

impl UnlockedSession {
    /// What [`reopen_item`] needs, copied out so the session's owner can let go of it first.
    pub fn reopen_target(&self) -> ReopenTarget {
        ReopenTarget { kind: self.kind, mount_point: self.mount_point.clone(), primary_file: self.primary_file.clone() }
    }

    pub fn verify_claim(&self) -> LwResult<()> {
        coordination::verify_held(self.held_claim()?)
    }

    /// Check that this device still holds the item's claim, then write the claim's
    /// heartbeat ([`coordination::touch_heartbeat`]), so another device can see the item is
    /// in use here right now. `RECOVERY_REQUIRED` when the claim was cleared or taken over:
    /// stop writing to the item. `NETWORK_UNAVAILABLE` when the storage can't be reached.
    pub fn heartbeat(&self) -> LwResult<()> {
        coordination::touch_heartbeat(self.held_claim()?)
    }

    /// What is happening on the item's drive: files and folders open now, and the time
    /// since one was last opened or closed. `INVALID_SELECTION` when nothing is mounted.
    pub fn mount_activity(&mut self) -> LwResult<MountActivity> {
        match (self.engine.as_mut(), self.handle.as_ref()) {
            (Some(engine), Some(handle)) => engine.mount_activity(handle),
            _ => Err(LwError::new(ErrorCode::InvalidSelection, "the item has no drive")),
        }
    }

    /// Make the item's drive refuse every change from now on, until it's locked
    /// ([`VaultEngine::set_read_only`]). For a session whose claim was taken over on another
    /// device. `INVALID_SELECTION` when nothing is mounted.
    pub fn switch_to_read_only(&mut self) -> LwResult<()> {
        match (self.engine.as_mut(), self.handle.as_ref()) {
            (Some(engine), Some(handle)) => engine.set_read_only(handle),
            _ => Err(LwError::new(ErrorCode::InvalidSelection, "the item has no drive")),
        }
    }

    /// True when the process of the session's engine has exited, so its drive is gone (or dead)
    /// and nothing more reaches the vault through it. A lock then ends the session.
    pub fn engine_exited(&mut self) -> bool {
        self.engine.as_mut().is_some_and(|engine| engine.has_exited())
    }

    fn held_claim(&self) -> LwResult<&HeldClaim> {
        self.claim
            .as_ref()
            .ok_or_else(|| LwError::new(ErrorCode::RecoveryRequired, "the session no longer holds a claim"))
    }
}

/// Unlock: inspect, refuse if a shared marker or another claim exists, acquire a session
/// claim, authenticate (wrong password: release the claim, no mount), compare the engine
/// vault ID with the descriptor (`VAULT_ID_MISMATCH`), allocate a private mount target,
/// mount, verify the mount point is ready, optionally open the item. Any failure after the
/// claim releases it only once nothing is mounted. Mount unavailable: `DEPENDENCY_MISSING`,
/// never a plaintext fallback.
///
/// A protected file (plan section 10): the vault's `.lockwell/item.json` is read and parsed
/// strictly (`UNSUPPORTED_FORMAT` when it's missing or damaged), and the vault is mounted with
/// only its `content/` folder as the mount root, so `.lockwell/` is never visible to programs.
/// [`UnlockedSession::primary_file`] is the file on the mount when the vault listing shows it
/// as a regular file (never a link) directly in `content/`. With `open_file_manager`, that
/// file opens with its default app. A program or script isn't started: its folder opens
/// instead, with a [`UnlockedSession::notice`]. The engine must support mount roots and
/// metadata, else `DEPENDENCY_MISSING`.
pub fn unlock(ctx: &OpContext, request: UnlockRequest) -> LwResult<UnlockedSession> {
    validate_existing_password(&request.password)
        .map_err(|error| LwError::new(ErrorCode::AuthFailedOrKeyMetadataInvalid, error.to_string()))?;
    let item = resolve_item(&request.launcher)?;
    let kind = item.descriptor.kind;
    require_no_transaction(&item)?;
    let session_id = SessionId::new_random();
    let claim = coordination::acquire(
        &item.layout.coordination_dir,
        ClaimPurpose::Session,
        ClaimIds { session_id: Some(session_id), operation_id: None },
        ctx.device_label.as_deref(),
    )?;
    let mut engine = None;
    let mut target = None;
    // Set right before the mount call. Until then nothing can be mounted.
    let mut mount_requested = false;
    let result = (|| {
        let checked = resolve_item(&request.launcher)?;
        if checked.descriptor != item.descriptor {
            return Err(LwError::new(ErrorCode::VaultIdMismatch, "the launcher changed before the session started"));
        }
        require_no_transaction(&checked)?;
        // Checks the claim is still this one, then writes its first heartbeat, so another
        // device's guided recovery sees the item in use from the start.
        coordination::touch_heartbeat(&claim)?;
        let worker = engine.insert(ctx.engines.spawn()?);
        let capabilities = worker.hello()?.capabilities;
        if !capabilities.mount {
            return Err(no_mount_provider());
        }
        if kind == ItemKind::File && !(capabilities.mount_root && capabilities.metadata) {
            return Err(LwError::new(
                ErrorCode::DependencyMissing,
                "the encryption engine is too old to open a protected file. Update Lockwell",
            ));
        }
        let handle =
            authenticate(worker.as_mut(), &item.layout.vault_dir, &request.password, item.descriptor.engine_vault_id)?;
        // A protected file: which file to open, checked before anything is mounted. The
        // handle stays open, so a failure here is closed with the engine below.
        let primary = match kind {
            ItemKind::Directory => None,
            ItemKind::File => Some(find_primary(worker.as_mut(), &handle)?),
        };
        let allocated = target.insert(ctx.platform.allocate_mount(session_id)?);
        let expected = PathBuf::from(allocated.to_wire()?);
        mount_requested = true;
        let root = (kind == ItemKind::File).then_some(FILE_CONTENT_DIR);
        let mounted = worker.mount_with_root(&handle, allocated, request.mode, VOLUME_NAME, root)?;
        if mounted.mount_point != expected || !std::fs::metadata(&expected).is_ok_and(|metadata| metadata.is_dir()) {
            return Err(LwError::new(
                ErrorCode::MountFailed,
                "the decrypted view was not available at the allocated path",
            ));
        }
        let primary_file = primary.flatten().map(|name| expected.join(name));
        Ok((handle, expected, primary_file))
    })();
    let key_file_restored = matches!(&result, Ok((handle, _, _)) if handle.key_file_restored());
    let (handle, mount_point, primary_file) = match result {
        Ok(mounted) => mounted,
        Err(error) => {
            // Once the mount was requested, a mount may exist until the engine stops cleanly,
            // so the claim stays. Before that nothing can be mounted: a worker that doesn't
            // stop cleanly is stopped when it's dropped, and the claim is released.
            if let Some(mut engine) = engine {
                if mount_requested
                    && engine.has_exited()
                    && let Some(target) = target.as_ref()
                {
                    drop(engine);
                    return Err(unlock_engine_gone(
                        ctx,
                        session_id,
                        target,
                        claim,
                        &item.launcher.path,
                        &item.launcher.display_name,
                    ));
                }
                if let Err(failure) = engine.shutdown() {
                    if mount_requested {
                        return Err(should_recover("stopping a failed unlock", &failure));
                    }
                    tracing::warn!(
                        code = %failure.code,
                        "the engine didn't stop cleanly after a failed unlock without a mount"
                    );
                }
            }
            if let Some(target) = target
                && let Err(failure) = ctx.platform.release_mount(session_id, &target)
            {
                if mount_requested {
                    return Err(should_recover("releasing the mount location", &failure));
                }
                tracing::warn!(code = %failure.code, "the unused mount location couldn't be released");
            }
            coordination::release(claim).map_err(|failure| should_recover("releasing the session claim", &failure))?;
            return Err(error);
        }
    };
    let mut notice = open_item(ctx, kind, &mount_point, primary_file.as_deref(), request.open_file_manager);
    if key_file_restored {
        notice = Some(match notice {
            Some(first) => format!("{first} {KEY_FILE_RESTORED}"),
            None => KEY_FILE_RESTORED.to_string(),
        });
    }
    // An item in a sync folder: claims can't keep another device out while one is offline.
    if let Some(service) = lockwell_platform::sync_service(&item.launcher.parent) {
        let note = if request.mode == AccessMode::ReadOnly {
            lockwell_platform::sync_read_only_note(&service)
        } else {
            lockwell_platform::sync_note(&service)
        };
        notice = Some(match notice {
            Some(first) => format!("{first} {note}"),
            None => note,
        });
    }
    Ok(UnlockedSession {
        session_id,
        package_id: item.descriptor.package_id,
        engine_vault_id: item.descriptor.engine_vault_id,
        launcher: item.launcher.path,
        display_name: item.launcher.display_name,
        kind,
        mount_point,
        primary_file,
        notice,
        mode: request.mode,
        unlocked_at: SystemTime::now(),
        engine,
        handle: Some(handle),
        claim: Some(claim),
        target: target.ok_or_else(|| LwError::internal("mounted session has no allocated location"))?,
        shutdown_uncertain: false,
        failed_writes: 0,
    })
}

/// The protected file's name from its metadata, `Some` only when the vault holds it as a
/// regular file directly in `content/`. A link, a folder or nothing there gives `None`: the
/// mount still opens, so nothing the user saved is out of reach. Damaged or missing metadata
/// is `UNSUPPORTED_FORMAT`, and a vault without `content/` is `PAYLOAD_MISSING`.
fn find_primary(engine: &mut dyn VaultEngine, handle: &VaultHandle) -> LwResult<Option<String>> {
    let item = read_file_item(engine, handle)?;
    let wanted = item.content_path();
    let mut content = None;
    let mut primary = None;
    engine.list_tree(
        handle,
        false,
        &mut |entry| {
            if entry.path == FILE_CONTENT_DIR {
                content = Some(entry.kind);
            } else if entry.path == wanted {
                primary = Some(entry.kind);
            }
        },
        &mut lockwell_core::NoProgress,
        &lockwell_core::CancelToken::new(),
    )?;
    if content != Some(TreeEntryKind::Dir) {
        return Err(LwError::new(ErrorCode::PayloadMissing, "the protected file's content folder is missing"));
    }
    Ok((primary == Some(TreeEntryKind::File)).then_some(item.primary_name))
}

/// What an unlock says when the engine put the spare key file back.
const KEY_FILE_RESTORED: &str = "The item's key file was missing or damaged, so Lockwell restored it from its spare copy. Something may be \
                                 wrong with the disk or with a sync: make a backup of the item soon.";

/// What a protected file's notice says when the file itself isn't there.
const PRIMARY_MISSING: &str = "The protected file isn't in its unlocked folder any more. It may have been renamed or \
                               deleted there. The unlocked folder shows everything that's left.";

/// Open what was unlocked, if asked, and return a notice for the user. Failures to open
/// never fail the unlock. See [`show_item`] for the rules.
fn open_item(
    ctx: &OpContext,
    kind: ItemKind,
    mount_point: &Path,
    primary_file: Option<&Path>,
    open: bool,
) -> Option<String> {
    let (notice, shown) = show_item(ctx, kind, mount_point, primary_file, open);
    if let Err(error) = shown {
        tracing::warn!(code = %error.code, "could not open the mounted view in the file manager");
    }
    notice
}

/// What [`reopen_item`] needs from an unlocked session (see
/// [`UnlockedSession::reopen_target`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReopenTarget {
    pub kind: ItemKind,
    pub mount_point: PathBuf,
    pub primary_file: Option<PathBuf>,
}

/// Open an item that is already unlocked again, for example on a second double-click, with
/// the same rules as [`unlock`]. A protected file opens with its default app only while it's
/// still a regular file on the mount, checked first without following a link. Otherwise its
/// unlocked folder opens with a notice. Without `open` nothing starts. Returns the notice
/// for the user. Unlike [`unlock`], a file manager that can't be started is an error here,
/// because nothing else happened.
pub fn reopen_item(ctx: &OpContext, target: &ReopenTarget, open: bool) -> LwResult<Option<String>> {
    let primary = target
        .primary_file
        .as_deref()
        .filter(|file| std::fs::symlink_metadata(file).is_ok_and(|metadata| metadata.is_file()));
    let (notice, shown) = show_item(ctx, target.kind, &target.mount_point, primary, open);
    shown.map(|()| notice)
}

/// The rules [`open_item`] and [`reopen_item`] share. A folder opens in the file manager. A
/// protected file opens with its default app. When that's refused (a program or script) or
/// fails, or the file isn't there, its unlocked folder opens instead. Returns the notice for
/// the user, and the file manager's result when it was started. Without `open` nothing
/// starts.
fn show_item(
    ctx: &OpContext,
    kind: ItemKind,
    mount_point: &Path,
    primary_file: Option<&Path>,
    open: bool,
) -> (Option<String>, LwResult<()>) {
    let mut notice = (kind == ItemKind::File && primary_file.is_none()).then(|| PRIMARY_MISSING.to_string());
    if !open {
        return (notice, Ok(()));
    }
    if let Some(file) = primary_file {
        match ctx.platform.open_file(file) {
            Ok(()) => return (notice, Ok(())),
            Err(error) => {
                tracing::warn!(code = %error.code, "the protected file wasn't opened with its default app");
                notice = Some(if error.code == ErrorCode::InvalidSelection {
                    "Lockwell doesn't open programs or scripts automatically, so the unlocked folder is shown \
                     instead. Open the file yourself if you trust it."
                        .to_string()
                } else {
                    "The file couldn't be opened with its default app, so the unlocked folder is shown instead."
                        .to_string()
                });
            }
        }
    }
    (notice, ctx.platform.open_folder(mount_point))
}

/// Result of a lock attempt.
pub enum LockResult {
    /// Mount gone, handle closed, worker shut down, claim released, mount target released.
    /// `failed_writes` files lost their last changes: saving them failed, the program that
    /// saved them was told where the mount could tell it (Linux), and the vault is consistent
    /// without those changes. Tell the user. File names are never known here.
    ///
    /// `claim_taken_over`: the claim was cleared or taken over on another device before the
    /// lock, so the claim on the share isn't this device's and was left alone. Changes saved
    /// here after that may conflict with that device's. Tell the user.
    Locked { session_id: SessionId, failed_writes: u64, claim_taken_over: bool },
    /// Open files or unsaved changes. The session is still unlocked and returned intact.
    Busy { session: UnlockedSession, error: LwError },
    /// Storage unavailable or write state unknown. The claim stays held. The session is
    /// returned for a later retry or guided recovery.
    NeedsAttention { session: UnlockedSession, error: LwError },
    /// The engine's process exited while the item was being locked, so its drive is gone and
    /// nothing is left to retry. The session ends, but the claim stays on the share: the
    /// last writes may not have reached storage, so the guided stale claim recovery decides
    /// (`RECOVERY_REQUIRED` in `error`, which says so). With `claim_taken_over` the claim is
    /// another device's, nothing is left to clear here, and `error` is
    /// `WRITE_OUTCOME_UNKNOWN`.
    EngineGone { session_id: SessionId, error: LwError, claim_taken_over: bool },
    /// The engine's drive is gone, but it couldn't confirm that every change reached storage
    /// (the volume went away by itself, its file system didn't stop in time, or the final
    /// flush failed). A retry would get the same answer. The session ends as for
    /// [`LockResult::EngineGone`]: the mount location is released and the claim stays for the
    /// guided stale claim recovery (`RECOVERY_REQUIRED` in `error`, which says so), unless
    /// another device took it over (`claim_taken_over`, as for [`LockResult::EngineGone`]).
    WritesUnconfirmed { session_id: SessionId, error: LwError, claim_taken_over: bool },
    /// The item is locked: its drive is gone cleanly and the engine stopped. But the claim
    /// couldn't be released and its state on the share isn't known, so it needs the guided
    /// stale claim recovery before the item opens again (`RECOVERY_REQUIRED` in `error`,
    /// which says so). The session ends.
    ClaimKept { session_id: SessionId, failed_writes: u64, error: LwError },
}

/// How a lock ended, before the session is handed back in the [`LockResult`] or ends.
enum LockStep {
    Locked { failed_writes: u64, claim_taken_over: bool },
    Busy(LwError),
    NeedsAttention(LwError),
    EngineGone { error: LwError, claim_taken_over: bool },
    WritesUnconfirmed { error: LwError, claim_taken_over: bool },
    ClaimKept { failed_writes: u64, error: LwError },
}

impl LockStep {
    fn with(self, session: UnlockedSession) -> LockResult {
        let session_id = session.session_id;
        match self {
            LockStep::Locked { failed_writes, claim_taken_over } => {
                LockResult::Locked { session_id, failed_writes, claim_taken_over }
            }
            LockStep::Busy(error) => LockResult::Busy { session, error },
            LockStep::NeedsAttention(error) => LockResult::NeedsAttention { session, error },
            LockStep::EngineGone { error, claim_taken_over } => {
                LockResult::EngineGone { session_id, error, claim_taken_over }
            }
            LockStep::WritesUnconfirmed { error, claim_taken_over } => {
                LockResult::WritesUnconfirmed { session_id, error, claim_taken_over }
            }
            LockStep::ClaimKept { failed_writes, error } => LockResult::ClaimKept { session_id, failed_writes, error },
        }
    }
}

/// Lock: graceful unmount only, never forced (plan 6.4).
pub fn lock(ctx: &OpContext, mut session: UnlockedSession) -> LockResult {
    lock_in_place(ctx, &mut session).with(session)
}

/// [`lock`] for an owner that must not lose the session when the lock panics (a bug): `Err`
/// hands it back. How far the lock got isn't known then (its drive may still be there), so
/// it's marked like a session whose engine didn't stop cleanly: no later lock releases its
/// claim or its mount location, and every one asks for the guided recovery.
pub fn lock_or_keep(ctx: &OpContext, mut session: UnlockedSession) -> Result<LockResult, Box<UnlockedSession>> {
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| lock_in_place(ctx, &mut session))) {
        Ok(step) => Ok(step.with(session)),
        Err(_) => {
            session.shutdown_uncertain = true;
            Err(Box::new(session))
        }
    }
}

fn lock_in_place(ctx: &OpContext, session: &mut UnlockedSession) -> LockStep {
    if session.shutdown_uncertain {
        return LockStep::NeedsAttention(LwError::new(
            ErrorCode::RecoveryRequired,
            "the engine's previous shutdown could not be verified",
        ));
    }
    if let (Some(engine), Some(handle)) = (session.engine.as_mut(), session.handle.as_ref()) {
        let outcome = match engine.unmount_outcome(handle) {
            Ok(outcome) => outcome,
            Err(error) if engine.has_exited() => return engine_gone(ctx, session, &error),
            Err(error) => return LockStep::NeedsAttention(error),
        };
        if outcome.gone_uncertain() {
            return writes_unconfirmed(ctx, session, &outcome);
        }
        match outcome.report {
            CloseReport::Clean => session.failed_writes = outcome.failed_writes,
            CloseReport::OpenHandles => {
                return LockStep::Busy(LwError::new(
                    ErrorCode::OpenHandles,
                    "files on its drive are still open. Close them, then lock it again",
                ));
            }
            CloseReport::StorageUnavailable => {
                return LockStep::NeedsAttention(LwError::new(
                    ErrorCode::NetworkUnavailable,
                    "the vault storage is unavailable",
                ));
            }
            CloseReport::Uncertain => {
                return LockStep::NeedsAttention(LwError::new(
                    ErrorCode::WriteOutcomeUnknown,
                    "the engine could not verify unmount and flush",
                ));
            }
        }
        if let Some(handle) = session.handle.take()
            && let Err(error) = engine.close(handle)
        {
            return LockStep::NeedsAttention(error);
        }
    }
    if session.failed_writes > 0 {
        tracing::warn!(files = session.failed_writes, "the last changes to some files didn't reach storage");
    }
    if let Some(engine) = session.engine.take()
        && let Err(error) = engine.shutdown()
    {
        if error.code == ErrorCode::OpenHandles {
            // It says a drive is still there after all.
            session.shutdown_uncertain = true;
            return LockStep::NeedsAttention(error);
        }
        // The drive is gone cleanly and the vault is closed, so nothing of the item depends on
        // how the engine's process ends. Keeping the session for it would leave an item that
        // every later lock refuses and that no recovery can clear.
        tracing::warn!(code = %error.code, "the engine didn't stop cleanly after a clean lock");
    }
    if let Err(error) = ctx.platform.release_mount(session.session_id, &session.target) {
        return LockStep::NeedsAttention(error);
    }
    let failed_writes = session.failed_writes;
    if let Some(claim) = session.claim.take() {
        // The claim was cleared or replaced on another device while the item was unlocked
        // here. The drive is gone, so this device has stopped writing. What's on the share
        // now is someone else's claim, or nothing, and isn't this device's to release. The
        // caller tells the user: changes saved here since may conflict with that device's.
        if let Err(error) = coordination::verify_held(&claim)
            && error.code == ErrorCode::RecoveryRequired
        {
            tracing::warn!(code = %error.code, "an item was locked after its claim was taken over elsewhere");
            return LockStep::Locked { failed_writes, claim_taken_over: true };
        }
        session.claim = Some(claim);
    }
    if let Some(claim) = session.claim.take()
        && let Err(failure) = coordination::try_release(claim)
    {
        return release_failed(session, *failure);
    }
    LockStep::Locked { failed_writes, claim_taken_over: false }
}

/// How to clear the claim of the item of `launcher`: "clear its claim with ...".
fn recover_claim_command(launcher: &Path) -> String {
    format!("the Lockwell app (unlock the item there), or with lockwell recover-claim \"{}\"", launcher.display())
}

/// The claim release at the end of a lock failed. The drive is gone and the engine stopped,
/// so only the claim is left. A claim that's still there unchanged keeps the session for a
/// retry. One whose state isn't known ends the session as locked, and the claim needs the
/// guided recovery: a session kept for it would answer every later lock with a warning and
/// never end.
fn release_failed(session: &mut UnlockedSession, failure: coordination::ReleaseFailed) -> LockStep {
    session.claim = failure.claim;
    if session.claim.is_some() {
        return LockStep::NeedsAttention(failure.error);
    }
    tracing::warn!(code = %failure.error.code, "a locked item's claim couldn't be released");
    LockStep::ClaimKept {
        failed_writes: session.failed_writes,
        error: LwError::new(
            ErrorCode::RecoveryRequired,
            format!(
                "{} is locked, but its claim couldn't be released ({}). Check that no other device has it open, \
                 then clear the claim with {} to open it again",
                session.display_name,
                failure.error.message,
                recover_claim_command(&session.launcher)
            ),
        ),
    }
}

/// What a session that ended without a clean lock asks the user to do, after `what`
/// happened: clear its claim, or, when another device took the claim over
/// (`claim_taken_over`), nothing here (the claim is that device's) but check for conflicts.
/// `RECOVERY_REQUIRED` for the first, `WRITE_OUTCOME_UNKNOWN` for the second.
fn ended_error(session: &UnlockedSession, what: &str, claim_taken_over: bool) -> LwError {
    let name = &session.display_name;
    if claim_taken_over {
        return LwError::new(
            ErrorCode::WriteOutcomeUnknown,
            format!(
                "{what} {name} is in use on another device now: its claim was cleared or taken over there, so \
                 there's no claim to clear here. Changes saved here after that may conflict with its changes: check \
                 the files you changed last once it's locked there"
            ),
        );
    }
    LwError::new(
        ErrorCode::RecoveryRequired,
        format!(
            "{what} Check the item's files, then clear its claim with {} to open it again",
            recover_claim_command(&session.launcher)
        ),
    )
}

/// [`LockResult::EngineGone`]: the session ends, the mount location is released, the claim
/// stays. A WinFsp drive ends with the process that served it. A FUSE mount on macOS and
/// Linux outlives it, dead, so it's detached first. Nothing can reach the vault through it
/// any more. If it can't be detached, the session stays for a retry (`ITEM_BUSY`).
fn engine_gone(ctx: &OpContext, session: &mut UnlockedSession, error: &LwError) -> LockStep {
    tracing::warn!(code = %error.code, "the engine stopped while an item was being locked");
    if let Err(detach) = ctx.platform.detach_dead_mount(session.session_id, &session.target) {
        tracing::warn!(code = %detach.code, "the mount of a stopped engine couldn't be detached");
        return LockStep::NeedsAttention(detach);
    }
    session.handle = None;
    session.engine = None;
    let claim_taken_over = end_keeping_claim(ctx, session.session_id, &session.target, session.claim.take());
    let what = format!(
        "Lockwell's engine stopped while {} was being locked, and its drive is gone. Changes that were still being \
         saved may not have reached storage.",
        session.display_name
    );
    LockStep::EngineGone { error: ended_error(session, &what, claim_taken_over), claim_taken_over }
}

/// [`LockResult::WritesUnconfirmed`]: the engine still runs, but its drive is gone and it
/// can't confirm the write state. Its vault is closed and it's stopped (the stop reports the
/// same uncertainty, which changes nothing now), then the session ends as in [`engine_gone`].
/// Nothing is force-detached: the engine said the drive is gone.
fn writes_unconfirmed(ctx: &OpContext, session: &mut UnlockedSession, outcome: &UnmountOutcome) -> LockStep {
    tracing::warn!(files = outcome.failed_writes, "an item's drive ended without a confirmed flush");
    if let Some(mut engine) = session.engine.take() {
        if let Some(handle) = session.handle.take()
            && let Err(error) = engine.close(handle)
        {
            tracing::warn!(code = %error.code, "the vault of an ended drive didn't close cleanly");
        }
        if let Err(error) = engine.shutdown() {
            tracing::info!(code = %error.code, "the engine of an ended drive stopped with a warning");
        }
    }
    let claim_taken_over = end_keeping_claim(ctx, session.session_id, &session.target, session.claim.take());
    let lost = match outcome.failed_writes {
        0 => String::new(),
        1 => " The last changes to 1 file didn't reach storage.".to_string(),
        n => format!(" The last changes to {n} files didn't reach storage."),
    };
    let what = format!(
        "{}'s drive closed, but Lockwell couldn't confirm that every change reached storage.{lost}",
        session.display_name
    );
    LockStep::WritesUnconfirmed { error: ended_error(session, &what, claim_taken_over), claim_taken_over }
}

/// A session's drive is gone without a clean lock: release its mount location and keep its
/// claim for the guided stale claim recovery, without this device's heartbeat. That recovery
/// refuses while a heartbeat is recent, and this device has stopped using the item. True
/// when the claim turned out to be another device's by now: nothing of it was touched.
fn end_keeping_claim(ctx: &OpContext, session_id: SessionId, target: &MountTarget, claim: Option<HeldClaim>) -> bool {
    if let Err(failure) = ctx.platform.release_mount(session_id, target) {
        tracing::warn!(code = %failure.code, "the mount location of an ended session couldn't be released");
    }
    let mut taken_over = false;
    if let Some(claim) = claim {
        // Checks first that the claim is still this device's.
        match coordination::remove_heartbeat(&claim) {
            Ok(()) => {}
            Err(failure) if failure.code == ErrorCode::RecoveryRequired => {
                tracing::warn!(code = %failure.code, "the claim of an ended session was taken over elsewhere");
                taken_over = true;
            }
            Err(failure) => {
                tracing::warn!(code = %failure.code, "the heartbeat of a kept claim couldn't be removed");
            }
        }
        // Dropped, not released: whether every write reached storage isn't known.
        drop(claim);
    }
    taken_over
}

/// A failed unlock whose engine exited after the mount was asked for. A FUSE mount outlives
/// its process, dead, and an unreadable folder in the mount root counts as in use, so the
/// guided recovery would refuse for good: it's detached first, then the session ends as in
/// [`engine_gone`]. `RECOVERY_REQUIRED` either way, because something may have been written.
fn unlock_engine_gone(
    ctx: &OpContext,
    session_id: SessionId,
    target: &MountTarget,
    claim: HeldClaim,
    launcher: &Path,
    display_name: &str,
) -> LwError {
    tracing::warn!("the engine stopped while an item was being unlocked");
    if let Err(detach) = ctx.platform.detach_dead_mount(session_id, target) {
        tracing::warn!(code = %detach.code, "the mount of a stopped engine couldn't be detached");
        // Dropped, not released: a mount may still be there.
        drop(claim);
        return should_recover("detaching the drive of a stopped engine", &detach);
    }
    end_keeping_claim(ctx, session_id, target, Some(claim));
    LwError::new(
        ErrorCode::RecoveryRequired,
        format!(
            "Lockwell's engine stopped while {display_name} was being unlocked. Its drive is gone. Check the item's \
             files, then clear its claim with {} to open it again",
            recover_claim_command(launcher)
        ),
    )
}

pub(crate) fn require_no_transaction(item: &ResolvedPackage) -> LwResult<()> {
    if let Some(marker) = coordination::read_txn_marker(&item.layout.coordination_dir)? {
        return Err(LwError::new(
            ErrorCode::RecoveryRequired,
            format!("operation {} is still pending", marker.operation_id),
        ));
    }
    Ok(())
}

fn should_recover(action: &str, error: &LwError) -> LwError {
    LwError::new(ErrorCode::RecoveryRequired, format!("{action} failed ({}): {}", error.code, error.message))
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::io::{BufWriter, Write};
    use std::panic::{self, AssertUnwindSafe};
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    use lockwell_core::{CancelToken, NoProgress};
    use lockwell_engine_api::{MockController, MockEngine, WorkerConfig};
    use lockwell_platform::{AppDirs, MountTargetSpec};

    use super::*;
    use crate::context::{EngineFactory, FakePlatform, NoFaults, PlatformHooks, WorkerEngineFactory};
    use crate::journal::Journal;
    use crate::protect::{OriginalPolicy, ProtectRequest, protect_folder};

    struct SharedMock(MockController);

    impl EngineFactory for SharedMock {
        fn spawn(&self) -> LwResult<Box<dyn VaultEngine>> {
            Ok(Box::new(MockEngine::with_controller(self.0.clone())))
        }
    }

    fn password() -> Secret {
        Secret::from_string("test-only folder password".into())
    }

    /// A protected folder, an engine controller with a fake mount, and the context.
    fn protected() -> (tempfile::TempDir, OpContext, MockController, PathBuf) {
        let tmp = tempfile::tempdir().unwrap();
        let ctl = MockController::new();
        ctl.enable_fake_mount(true);
        let root = test_root(&tmp);
        let platform = Arc::new(FakePlatform::new(&root.join("app").join("mounts")));
        let (ctx, launcher) = protect_sample(&root, Arc::new(SharedMock(ctl.clone())), platform);
        (tmp, ctx, ctl, launcher)
    }

    fn test_root(tmp: &tempfile::TempDir) -> PathBuf {
        #[cfg(unix)]
        return fs::canonicalize(tmp.path()).unwrap();
        #[cfg(not(unix))]
        return lockwell_platform::long_selection_path(tmp.path()).unwrap();
    }

    /// Protects a synthetic folder under `root` with `engines` and returns the context and the
    /// launcher.
    fn protect_sample(
        root: &Path,
        engines: Arc<dyn EngineFactory>,
        platform: Arc<dyn PlatformHooks>,
    ) -> (OpContext, PathBuf) {
        let source = root.join("share").join("Session data");
        fs::create_dir_all(&source).unwrap();
        fs::write(source.join("a.txt"), b"synthetic sample bytes").unwrap();
        let ctx = OpContext {
            engines,
            journal: Journal::open(&root.join("app").join("journal")).unwrap(),
            platform,
            faults: Arc::new(NoFaults),
            scan_policy: Default::default(),
            device_label: None,
        };
        let launcher = protect_folder(
            &ctx,
            ProtectRequest {
                source,
                password: password(),
                confirmation: password(),
                original: OriginalPolicy::Delete,
                display_stem: None,
                acknowledged_quiescence: true,
                reminder: None,
            },
            &mut NoProgress,
            &CancelToken::new(),
        )
        .unwrap()
        .launcher;
        (ctx, launcher)
    }

    fn request(launcher: &Path, password: Secret) -> UnlockRequest {
        UnlockRequest {
            launcher: launcher.to_path_buf(),
            password,
            mode: AccessMode::ReadWrite,
            open_file_manager: false,
        }
    }

    fn claim(ctx: &OpContext, launcher: &Path) -> ClaimStatus {
        inspect_item(ctx, launcher).unwrap().claim
    }

    #[test]
    fn unlock_and_lock_release_the_claim_only_after_a_clean_unmount() {
        let (_tmp, ctx, ctl, launcher) = protected();
        let session = unlock(&ctx, request(&launcher, password())).unwrap();
        assert!(matches!(claim(&ctx, &launcher), ClaimStatus::Held(ref info) if info.purpose == ClaimPurpose::Session));
        ctl.set_unmount_report(CloseReport::OpenHandles);
        let LockResult::Busy { session, error } = lock(&ctx, session) else {
            panic!("open files must keep it unlocked")
        };
        assert_eq!(error.code, ErrorCode::OpenHandles);
        assert!(!claim(&ctx, &launcher).is_free());
        ctl.set_unmount_report(CloseReport::StorageUnavailable);
        let LockResult::NeedsAttention { session, error } = lock(&ctx, session) else { panic!("storage offline") };
        assert_eq!(error.code, ErrorCode::NetworkUnavailable);
        assert!(!claim(&ctx, &launcher).is_free());
        ctl.set_unmount_report(CloseReport::Uncertain);
        let LockResult::NeedsAttention { session, error } = lock(&ctx, session) else { panic!("uncertain flush") };
        assert_eq!(error.code, ErrorCode::WriteOutcomeUnknown);
        assert!(!claim(&ctx, &launcher).is_free());
        ctl.set_unmount_report(CloseReport::Clean);
        assert!(matches!(lock(&ctx, session), LockResult::Locked { .. }));
        assert!(claim(&ctx, &launcher).is_free());
    }

    #[test]
    fn wrong_password_releases_the_claim_even_if_the_engine_stops_badly() {
        let (_tmp, ctx, ctl, launcher) = protected();
        let wrong = || Secret::from_string("not the folder password".into());
        assert_eq!(
            unlock(&ctx, request(&launcher, wrong())).err().unwrap().code,
            ErrorCode::AuthFailedOrKeyMetadataInvalid
        );
        assert!(claim(&ctx, &launcher).is_free());
        // Nothing was mounted, so a worker that doesn't stop cleanly can't hold a mount: the
        // claim goes and the user still learns that the password was wrong.
        ctl.fail_next("shutdown", ErrorCode::WriteOutcomeUnknown);
        let error = unlock(&ctx, request(&launcher, wrong())).err().unwrap();
        assert_eq!(error.code, ErrorCode::AuthFailedOrKeyMetadataInvalid, "{error}");
        assert!(claim(&ctx, &launcher).is_free());
        // Without a mount provider nothing is mounted either.
        ctl.enable_fake_mount(false);
        ctl.fail_next("shutdown", ErrorCode::WriteOutcomeUnknown);
        let error = unlock(&ctx, request(&launcher, password())).err().unwrap();
        assert_eq!(error.code, ErrorCode::DependencyMissing, "{error}");
        assert!(claim(&ctx, &launcher).is_free());
        assert_eq!(ctl.calls("mount"), 0);
    }

    #[test]
    fn the_mount_provider_check_needs_no_password_and_takes_no_claim() {
        let (_tmp, ctx, ctl, launcher) = protected();
        let authenticated = ctl.calls("authenticate");
        check_mount_provider(&ctx).unwrap();
        ctl.enable_fake_mount(false);
        assert_eq!(check_mount_provider(&ctx).unwrap_err().code, ErrorCode::DependencyMissing);
        // A worker that doesn't stop cleanly changes nothing: nothing was opened.
        ctl.fail_next("shutdown", ErrorCode::WriteOutcomeUnknown);
        assert_eq!(check_mount_provider(&ctx).unwrap_err().code, ErrorCode::DependencyMissing);
        ctl.fail_next("hello", ErrorCode::Internal);
        assert_eq!(check_mount_provider(&ctx).unwrap_err().code, ErrorCode::Internal);
        assert!(claim(&ctx, &launcher).is_free());
        assert_eq!(ctl.calls("authenticate"), authenticated, "no vault was opened");
        assert_eq!(ctl.calls("mount"), 0);
    }

    #[test]
    fn a_failed_mount_keeps_the_claim_while_a_mount_may_exist() {
        let (_tmp, ctx, ctl, launcher) = protected();
        // A clean mount failure and a clean engine stop: nothing is mounted.
        ctl.fail_next("mount", ErrorCode::MountFailed);
        assert_eq!(unlock(&ctx, request(&launcher, password())).err().unwrap().code, ErrorCode::MountFailed);
        assert!(claim(&ctx, &launcher).is_free());
        // The mount was asked for and the engine didn't stop cleanly: a mount may exist.
        ctl.fail_next("mount", ErrorCode::MountFailed);
        ctl.fail_next("shutdown", ErrorCode::OpenHandles);
        assert_eq!(unlock(&ctx, request(&launcher, password())).err().unwrap().code, ErrorCode::RecoveryRequired);
        assert!(!claim(&ctx, &launcher).is_free());
    }

    #[test]
    fn unlock_refuses_a_pending_operation_without_taking_the_claim() {
        let (_tmp, ctx, _ctl, launcher) = protected();
        let item = resolve_item(&launcher).unwrap();
        let op = lockwell_core::OperationId::new_random();
        let marker = TxnMarker::new(
            op,
            lockwell_core::OperationKind::ChangePassword,
            "staging",
            Some(item.descriptor.package_id),
        )
        .unwrap();
        coordination::write_txn_marker(&item.layout.coordination_dir, &marker).unwrap();
        assert_eq!(unlock(&ctx, request(&launcher, password())).err().unwrap().code, ErrorCode::RecoveryRequired);
        assert!(claim(&ctx, &launcher).is_free());
    }

    #[test]
    fn a_busy_lock_keeps_the_session_whole_and_a_later_lock_succeeds() {
        let (_tmp, ctx, ctl, launcher) = protected();
        let session = unlock(&ctx, request(&launcher, password())).unwrap();
        let (session_id, mount_point, target) =
            (session.session_id, session.mount_point.clone(), session.target.clone());
        let (closes, shutdowns) = (ctl.calls("close"), ctl.calls("shutdown"));
        ctl.set_unmount_report(CloseReport::OpenHandles);
        let LockResult::Busy { session, error } = lock(&ctx, session) else {
            panic!("open files must keep it unlocked")
        };
        assert_eq!(error.code, ErrorCode::OpenHandles);
        assert_eq!((session.session_id, &session.mount_point, &session.target), (session_id, &mount_point, &target));
        assert!(session.engine.is_some() && session.handle.is_some(), "the worker and the vault stay open");
        session.verify_claim().unwrap();
        assert!(!session.shutdown_uncertain);
        assert_eq!((ctl.calls("close"), ctl.calls("shutdown")), (closes, shutdowns), "nothing was closed");
        ctl.set_unmount_report(CloseReport::Clean);
        assert!(
            matches!(lock(&ctx, session), LockResult::Locked { session_id: id, failed_writes: 0, claim_taken_over: false } if id == session_id)
        );
        assert_eq!((ctl.calls("close"), ctl.calls("shutdown")), (closes + 1, shutdowns + 1));
        assert!(claim(&ctx, &launcher).is_free());
    }

    /// A lock whose unmount was clean but whose engine counted failed writes still locks and
    /// releases the claim: the vault is consistent, only those files' last changes are lost.
    /// The count comes with the result, so the user can be told.
    #[test]
    fn a_clean_lock_with_failed_writes_locks_and_reports_them() {
        let (_tmp, ctx, ctl, launcher) = protected();
        let mut session = unlock(&ctx, request(&launcher, password())).unwrap();
        ctl.set_failed_writes(2);
        assert_eq!(session.mount_activity().unwrap().failed_writes, 2);
        let LockResult::Locked { failed_writes, .. } = lock(&ctx, session) else { panic!("the vault is consistent") };
        assert_eq!(failed_writes, 2);
        assert!(claim(&ctx, &launcher).is_free());
    }

    /// A drive that ended without a confirmed flush (the engine answers uncertain and says the
    /// mount is gone) ends the session like an engine that stopped: no retry can do better.
    /// The mount location is released, the claim stays without this device's heartbeat, and
    /// the error tells the user to check the files and run recover-claim.
    #[test]
    fn a_drive_that_ended_unconfirmed_ends_the_session_and_keeps_the_claim() {
        let (_tmp, ctx, ctl, launcher) = protected();
        let session = unlock(&ctx, request(&launcher, password())).unwrap();
        let mount_point = session.mount_point.clone();
        session.heartbeat().unwrap();
        let coordination_dir = resolve_item(&launcher).unwrap().layout.coordination_dir;
        assert!(coordination::read_heartbeat(&coordination_dir).unwrap().is_some());
        ctl.set_unmount_report(CloseReport::Uncertain);
        ctl.set_unmount_ends_mount(true);
        ctl.set_failed_writes(1);
        let (closes, shutdowns) = (ctl.calls("close"), ctl.calls("shutdown"));
        let LockResult::WritesUnconfirmed { error, .. } = lock(&ctx, session) else {
            panic!("the drive is gone, so the session ends")
        };
        assert_eq!(error.code, ErrorCode::RecoveryRequired);
        assert!(error.message.contains("recover-claim") && error.message.contains("1 file"), "{error}");
        assert_eq!((ctl.calls("close"), ctl.calls("shutdown")), (closes + 1, shutdowns + 1), "the engine stopped");
        assert!(!mount_point.exists(), "the mount location was released");
        assert!(matches!(claim(&ctx, &launcher), ClaimStatus::Held(_)), "the claim stays for the guided recovery");
        assert!(coordination::read_heartbeat(&coordination_dir).unwrap().is_none(), "no heartbeat points here");
    }

    /// An engine that stopped during a lock ends the session and keeps the claim, without this
    /// device's heartbeat: the guided recovery refuses while a heartbeat is recent, and it
    /// would name this computer, where the item isn't open any more.
    #[test]
    fn an_engine_that_stopped_leaves_no_heartbeat_behind() {
        let (_tmp, ctx, ctl, launcher) = protected();
        let session = unlock(&ctx, request(&launcher, password())).unwrap();
        session.heartbeat().unwrap();
        let coordination_dir = resolve_item(&launcher).unwrap().layout.coordination_dir;
        ctl.set_exited(true);
        let LockResult::EngineGone { error, .. } = lock(&ctx, session) else { panic!("the engine stopped") };
        assert_eq!(error.code, ErrorCode::RecoveryRequired);
        assert!(matches!(claim(&ctx, &launcher), ClaimStatus::Held(_)));
        assert!(coordination::read_heartbeat(&coordination_dir).unwrap().is_none());
    }

    /// Another device clears the claim of the item behind `launcher` and takes it. Returns
    /// that device's claim.
    fn take_over(launcher: &Path) -> HeldClaim {
        let coordination_dir = resolve_item(launcher).unwrap().layout.coordination_dir;
        let observed = coordination::inspect(&coordination_dir).unwrap();
        coordination::clear_stale(&coordination_dir, &observed).unwrap();
        coordination::acquire(
            &coordination_dir,
            ClaimPurpose::Session,
            ClaimIds { session_id: Some(SessionId::new_random()), operation_id: None },
            Some("Other laptop"),
        )
        .unwrap()
    }

    fn held_by_other_laptop(ctx: &OpContext, launcher: &Path) -> bool {
        matches!(claim(ctx, launcher), ClaimStatus::Held(info) if info.device_label.as_deref() == Some("Other laptop"))
    }

    /// Audit 2026-12-09 finding 4: a lock that finds the claim taken over on another device
    /// locks, leaves that device's claim alone, and says so, so the user can be told.
    #[test]
    fn a_lock_after_a_takeover_says_so_and_leaves_the_other_claim() {
        let (_tmp, ctx, ctl, launcher) = protected();
        let session = unlock(&ctx, request(&launcher, password())).unwrap();
        let theirs = take_over(&launcher);
        ctl.set_failed_writes(1);
        let LockResult::Locked { failed_writes, claim_taken_over, .. } = lock(&ctx, session) else {
            panic!("the drive is gone cleanly, so the item is locked")
        };
        assert_eq!((failed_writes, claim_taken_over), (1, true));
        assert!(held_by_other_laptop(&ctx, &launcher), "their claim stays");
        coordination::release(theirs).unwrap();

        // Without a takeover nothing is said.
        let session = unlock(&ctx, request(&launcher, password())).unwrap();
        assert!(matches!(lock(&ctx, session), LockResult::Locked { claim_taken_over: false, .. }));
    }

    /// Audit 2026-12-09 finding 4: a session that ends without a clean lock after a takeover
    /// doesn't send the user to recover-claim: the claim is the other device's.
    #[test]
    fn an_ended_session_after_a_takeover_asks_for_no_claim_recovery() {
        let (_tmp, ctx, ctl, launcher) = protected();
        let session = unlock(&ctx, request(&launcher, password())).unwrap();
        let theirs = take_over(&launcher);
        coordination::touch_heartbeat(&theirs).unwrap();
        ctl.set_exited(true);
        let LockResult::EngineGone { error, claim_taken_over, .. } = lock(&ctx, session) else {
            panic!("the engine stopped")
        };
        assert!(claim_taken_over);
        assert_eq!(error.code, ErrorCode::WriteOutcomeUnknown, "{error}");
        assert!(!error.message.contains("recover-claim") && error.message.contains("another device"), "{error}");
        assert!(held_by_other_laptop(&ctx, &launcher));
        let coordination_dir = resolve_item(&launcher).unwrap().layout.coordination_dir;
        assert!(coordination::read_heartbeat(&coordination_dir).unwrap().is_some(), "their heartbeat stays");
        coordination::release(theirs).unwrap();

        // The drive ended unconfirmed: the same.
        ctl.set_exited(false);
        let session = unlock(&ctx, request(&launcher, password())).unwrap();
        let theirs = take_over(&launcher);
        ctl.set_unmount_report(CloseReport::Uncertain);
        ctl.set_unmount_ends_mount(true);
        let LockResult::WritesUnconfirmed { error, claim_taken_over, .. } = lock(&ctx, session) else {
            panic!("the drive ended unconfirmed")
        };
        assert!(claim_taken_over && !error.message.contains("recover-claim"), "{error}");
        coordination::release(theirs).unwrap();
    }

    /// A platform whose mount location release panics, as a bug would.
    struct PanickingRelease(FakePlatform);

    impl PlatformHooks for PanickingRelease {
        fn check_selectable(&self, path: &Path) -> LwResult<()> {
            self.0.check_selectable(path)
        }
        fn allocate_mount(&self, session: SessionId) -> LwResult<MountTarget> {
            self.0.allocate_mount(session)
        }
        fn release_mount(&self, _session: SessionId, _target: &MountTarget) -> LwResult<()> {
            panic!("a synthetic bug")
        }
        fn detach_dead_mount(&self, session: SessionId, target: &MountTarget) -> LwResult<()> {
            self.0.detach_dead_mount(session, target)
        }
        fn open_folder(&self, path: &Path) -> LwResult<()> {
            self.0.open_folder(path)
        }
        fn open_file(&self, path: &Path) -> LwResult<()> {
            self.0.open_file(path)
        }
    }

    /// Audit 2026-12-09: a lock that panics hands its session back instead of dropping it, and
    /// no later lock releases the claim, because how far it got isn't known.
    #[test]
    fn a_lock_that_panics_keeps_its_session_and_its_claim() {
        let tmp = tempfile::tempdir().unwrap();
        let ctl = MockController::new();
        ctl.enable_fake_mount(true);
        let root = test_root(&tmp);
        let platform = Arc::new(PanickingRelease(FakePlatform::new(&root.join("app").join("mounts"))));
        let (ctx, launcher) = protect_sample(&root, Arc::new(SharedMock(ctl.clone())), platform);
        let session = unlock(&ctx, request(&launcher, password())).unwrap();
        let session_id = session.session_id;
        let Err(session) = lock_or_keep(&ctx, session) else { panic!("the lock panicked") };
        assert_eq!(session.session_id, session_id);
        let LockResult::NeedsAttention { session, error } = lock(&ctx, *session) else {
            panic!("a lock after a panic never releases anything")
        };
        assert_eq!(error.code, ErrorCode::RecoveryRequired);
        session.verify_claim().unwrap();
    }

    /// A platform that records detaches and releases, and otherwise acts like [`FakePlatform`].
    struct Recording {
        inner: FakePlatform,
        calls: std::sync::Mutex<Vec<&'static str>>,
    }

    impl PlatformHooks for Recording {
        fn check_selectable(&self, path: &Path) -> LwResult<()> {
            self.inner.check_selectable(path)
        }
        fn allocate_mount(&self, session: SessionId) -> LwResult<MountTarget> {
            self.inner.allocate_mount(session)
        }
        fn release_mount(&self, session: SessionId, target: &MountTarget) -> LwResult<()> {
            self.calls.lock().unwrap().push("release");
            self.inner.release_mount(session, target)
        }
        fn detach_dead_mount(&self, session: SessionId, target: &MountTarget) -> LwResult<()> {
            self.calls.lock().unwrap().push("detach");
            self.inner.detach_dead_mount(session, target)
        }
        fn open_folder(&self, path: &Path) -> LwResult<()> {
            self.inner.open_folder(path)
        }
        fn open_file(&self, path: &Path) -> LwResult<()> {
            self.inner.open_file(path)
        }
    }

    /// An engine that exits after the mount was asked for leaves a dead FUSE mount, which the
    /// guided recovery counts as in use. The failed unlock detaches it and releases its folder,
    /// and keeps the claim for the recovery, as a lock does when its engine stops.
    #[test]
    fn an_unlock_whose_engine_stopped_after_mounting_detaches_the_dead_mount() {
        let tmp = tempfile::tempdir().unwrap();
        let ctl = MockController::new();
        ctl.enable_fake_mount(true);
        let root = test_root(&tmp);
        let platform = Arc::new(Recording {
            inner: FakePlatform::new(&root.join("app").join("mounts")),
            calls: Default::default(),
        });
        let (ctx, launcher) = protect_sample(&root, Arc::new(SharedMock(ctl.clone())), platform.clone());
        ctl.fail_next("mount", ErrorCode::MountFailed);
        ctl.set_exited(true);
        let error = unlock(&ctx, request(&launcher, password())).err().unwrap();
        assert_eq!(error.code, ErrorCode::RecoveryRequired);
        assert!(error.message.contains("recover-claim"), "{error}");
        assert_eq!(platform.calls.lock().unwrap().as_slice(), ["detach", "release"]);
        assert!(matches!(claim(&ctx, &launcher), ClaimStatus::Held(_)), "the claim stays for the guided recovery");
        let mounts = root.join("app").join("mounts");
        assert!(fs::read_dir(&mounts).map_or(true, |mut entries| entries.next().is_none()), "the folder was released");
    }

    /// A claim release that failed in a way that leaves the claim's state unknown no longer
    /// keeps a session whose drive and engine are gone: the item is locked, and the claim
    /// needs the guided recovery. A release that left the claim unchanged keeps the session
    /// for a retry, and the retry locks.
    #[test]
    fn a_lost_claim_release_ends_the_session_as_locked() {
        let (_tmp, ctx, _ctl, launcher) = protected();
        let mut session = unlock(&ctx, request(&launcher, password())).unwrap();
        let session_id = session.session_id;
        session.engine.take().unwrap().shutdown().unwrap();
        session.handle = None;
        session.failed_writes = 1;
        let unchanged = coordination::ReleaseFailed {
            error: LwError::new(ErrorCode::NetworkUnavailable, "the share is unreachable"),
            claim: session.claim.take(),
        };
        let step = release_failed(&mut session, unchanged);
        let LockResult::NeedsAttention { mut session, error } = step.with(session) else {
            panic!("the claim is still there, so a retry can release it")
        };
        assert_eq!(error.code, ErrorCode::NetworkUnavailable);
        assert!(session.claim.is_some());
        let lost = coordination::ReleaseFailed {
            error: LwError::new(ErrorCode::WriteOutcomeUnknown, "the storage dropped while moving the claim aside"),
            claim: None,
        };
        let kept = session.claim.take();
        let step = release_failed(&mut session, lost);
        let LockResult::ClaimKept { session_id: id, failed_writes, error } = step.with(session) else {
            panic!("the drive and the engine are gone, so the session ends")
        };
        assert_eq!((id, failed_writes), (session_id, 1));
        assert_eq!(error.code, ErrorCode::RecoveryRequired);
        assert!(error.message.contains("is locked") && error.message.contains("recover-claim"), "{error}");
        assert!(error.message.contains(&format!("recover-claim \"{}\"", launcher.display())), "{error}");
        drop(kept);
        assert!(matches!(claim(&ctx, &launcher), ClaimStatus::Held(_)));
    }

    // ------------------------------------------------------------ real worker and mount

    /// Mount locations from `lockwell_platform`'s own allocation under a temporary base:
    /// a free drive letter on Windows, a new private folder elsewhere. Everything is selectable.
    struct TestMounts(AppDirs);

    impl PlatformHooks for TestMounts {
        /// The part of the real check that matters here: Lockwell's own folders, which hold
        /// the mounts on macOS and Linux, can't be protected. The system folder rules are
        /// left out, because a macOS temp folder is under /private, which they refuse.
        fn check_selectable(&self, path: &Path) -> LwResult<()> {
            if self.0.all_locations().iter().any(|owned| path.starts_with(owned)) {
                return Err(LwError::new(ErrorCode::InvalidSelection, "Lockwell's own folders can't be protected"));
            }
            Ok(())
        }

        fn allocate_mount(&self, session: SessionId) -> LwResult<MountTarget> {
            Ok(match self.0.allocate_mount_target(session)? {
                MountTargetSpec::DriveLetter { letter, .. } => MountTarget::DriveLetter(letter),
                MountTargetSpec::Directory { path, .. } => MountTarget::Directory(path),
            })
        }

        fn release_mount(&self, session: SessionId, target: &MountTarget) -> LwResult<()> {
            let spec = match target {
                MountTarget::DriveLetter(letter) => {
                    MountTargetSpec::DriveLetter { session_id: session, letter: *letter }
                }
                MountTarget::Directory(path) => MountTargetSpec::Directory { session_id: session, path: path.clone() },
            };
            self.0.release_mount_target(&spec)
        }

        fn detach_dead_mount(&self, session: SessionId, target: &MountTarget) -> LwResult<()> {
            let spec = match target {
                MountTarget::DriveLetter(letter) => {
                    MountTargetSpec::DriveLetter { session_id: session, letter: *letter }
                }
                MountTarget::Directory(path) => MountTargetSpec::Directory { session_id: session, path: path.clone() },
            };
            self.0.detach_dead_mount(&spec)
        }

        fn open_folder(&self, _path: &Path) -> LwResult<()> {
            Ok(())
        }

        /// Never starts a program from a test.
        fn open_file(&self, _path: &Path) -> LwResult<()> {
            Ok(())
        }
    }

    /// The real worker, or `None` (after saying why) when this run doesn't mount for real.
    fn real_mount_engines(test: &str, root: &Path) -> Option<Arc<dyn EngineFactory>> {
        if std::env::var("LOCKWELL_EXPECT_MOUNT").as_deref() != Ok("1") {
            eprintln!("{test}: skipped because LOCKWELL_EXPECT_MOUNT isn't 1");
            return None;
        }
        let config = WorkerConfig::discover(root.join("crash")).expect("LOCKWELL_EXPECT_MOUNT=1 needs the real worker");
        Some(Arc::new(WorkerEngineFactory { config }))
    }

    /// True while the mount is visible: the drive letter exists (Windows), or the folder is
    /// there and shows the vault's files.
    fn mount_visible(mount_point: &Path) -> bool {
        if cfg!(windows) {
            mount_point.exists()
        } else {
            fs::read_dir(mount_point).is_ok_and(|mut entries| entries.next().is_some())
        }
    }

    fn assert_mount_gone(mount_point: &Path) {
        let deadline = Instant::now() + Duration::from_secs(10);
        while mount_visible(mount_point) {
            assert!(Instant::now() < deadline, "{} is still there after lock", mount_point.display());
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    /// Locks a session that a failed test left behind. Graceful only, retried for about a minute.
    fn lock_for_cleanup(ctx: &OpContext, mut session: UnlockedSession) {
        for _ in 0..20 {
            match lock(ctx, session) {
                LockResult::Locked { .. } => return,
                LockResult::EngineGone { error, .. }
                | LockResult::WritesUnconfirmed { error, .. }
                | LockResult::ClaimKept { error, .. } => panic!("the test session ended without a clean lock: {error}"),
                LockResult::Busy { session: s, error } | LockResult::NeedsAttention { session: s, error } => {
                    eprintln!("cleanup lock: {error}, retrying");
                    session = s;
                    std::thread::sleep(Duration::from_secs(1));
                }
            }
        }
        panic!("the test session couldn't be locked. Its worker keeps retrying the unmount until it exits.");
    }

    /// Plan 6.4 and AC-07 with the real worker and a real mount: a file held open with a write
    /// still in the program's buffer makes lock answer `Busy` with `OPEN_HANDLES` and leaves the
    /// session whole. Once the file is closed, lock succeeds, the drive is gone, and a new
    /// unlock shows every change.
    #[test]
    fn real_worker_lock_is_busy_while_a_file_is_open() {
        let test = "real_worker_lock_is_busy_while_a_file_is_open";
        let tmp = tempfile::tempdir().unwrap();
        let root = test_root(&tmp);
        let Some(engines) = real_mount_engines(test, &root) else { return };
        let mounts = Arc::new(TestMounts(AppDirs::under_base(&root.join("app")).unwrap()));
        let (ctx, launcher) = protect_sample(&root, engines, mounts);
        let pending = b"still in the program's buffer when lock was asked for".repeat(400);

        // Whatever happens in here, a session left in `slot` is locked below.
        let mut slot: Option<UnlockedSession> = None;
        let mut mount_points = Vec::new();
        let outcome = panic::catch_unwind(AssertUnwindSafe(|| {
            let session = slot.insert(unlock(&ctx, request(&launcher, password())).unwrap());
            let mount_point = session.mount_point.clone();
            mount_points.push(mount_point.clone());
            assert_eq!(fs::read(mount_point.join("a.txt")).unwrap(), b"synthetic sample bytes");
            fs::write(mount_point.join("added.txt"), b"written through the mount").unwrap();
            let mut editor =
                BufWriter::with_capacity(64 * 1024, fs::File::create(mount_point.join("pending.txt")).unwrap());
            editor.write_all(&pending).unwrap();

            let (session, error) = match lock(&ctx, slot.take().unwrap()) {
                LockResult::Busy { session, error } => (slot.insert(session), error),
                LockResult::NeedsAttention { session, error } => {
                    slot = Some(session);
                    panic!("lock needs attention: {error}");
                }
                LockResult::EngineGone { error, .. }
                | LockResult::WritesUnconfirmed { error, .. }
                | LockResult::ClaimKept { error, .. } => panic!("the session ended: {error}"),
                LockResult::Locked { .. } => panic!("lock must refuse while a file is open"),
            };
            assert_eq!(error.code, ErrorCode::OpenHandles);
            assert!(session.engine.is_some() && session.handle.is_some(), "the worker and the vault stay open");
            session.verify_claim().unwrap();
            assert!(mount_visible(&mount_point), "the mount stays in place");
            assert_eq!(fs::read(mount_point.join("added.txt")).unwrap(), b"written through the mount");
            assert!(!claim(&ctx, &launcher).is_free());

            // The program saves and closes the file. Lock now succeeds.
            let file = editor.into_inner().unwrap();
            file.sync_all().unwrap();
            drop(file);
            let LockResult::Locked { .. } = lock(&ctx, slot.take().unwrap()) else {
                panic!("lock must succeed once the file is closed")
            };
            assert_mount_gone(&mount_point);
            assert!(claim(&ctx, &launcher).is_free());

            // A new unlock shows every change, the buffered write included.
            let session = slot.insert(unlock(&ctx, request(&launcher, password())).unwrap());
            let mount_point = session.mount_point.clone();
            mount_points.push(mount_point.clone());
            assert_eq!(fs::read(mount_point.join("pending.txt")).unwrap(), pending);
            assert_eq!(fs::read(mount_point.join("added.txt")).unwrap(), b"written through the mount");
            let LockResult::Locked { .. } = lock(&ctx, slot.take().unwrap()) else { panic!("nothing is open") };
            assert_mount_gone(&mount_point);
        }));
        if let Some(session) = slot.take() {
            lock_for_cleanup(&ctx, session);
        }
        for mount_point in &mount_points {
            assert_mount_gone(mount_point);
        }
        if let Err(failure) = outcome {
            panic::resume_unwind(failure);
        }
        assert!(claim(&ctx, &launcher).is_free());
    }

    /// Plan section 10, AC-21, AC-22 and AC-24 with the real worker and a real mount: a
    /// protected file unlocks with only its `content/` folder as the drive (`.lockwell/` isn't
    /// there), an editor saves by writing a temp file and renaming it over the file and leaves
    /// a lock file next to it, lock is refused while the file is open, and remove protection
    /// gives back the saved bytes under the original name plus the lock file in
    /// `<name>.lockwell-extra-files`. Nothing is launched: the test unlocks without opening.
    #[test]
    fn real_worker_protected_file_round_trip_through_a_mount() {
        let test = "real_worker_protected_file_round_trip_through_a_mount";
        let tmp = tempfile::tempdir().unwrap();
        let root = test_root(&tmp);
        let Some(engines) = real_mount_engines(test, &root) else { return };
        let mounts = Arc::new(TestMounts(AppDirs::under_base(&root.join("app")).unwrap()));
        let share = root.join("share");
        fs::create_dir_all(&share).unwrap();
        let source = share.join("Quarterly report.docx");
        fs::write(&source, b"synthetic report, first draft").unwrap();
        let ctx = OpContext {
            engines,
            journal: Journal::open(&root.join("app").join("journal")).unwrap(),
            platform: mounts,
            faults: Arc::new(NoFaults),
            scan_policy: Default::default(),
            device_label: None,
        };
        let protected = crate::protect::protect_file(
            &ctx,
            crate::protect::ProtectFileRequest {
                source: source.clone(),
                password: password(),
                confirmation: password(),
                original: OriginalPolicy::Delete,
                display_stem: Some("Work item".into()),
                acknowledged_quiescence: true,
                reminder: None,
            },
            &mut NoProgress,
            &CancelToken::new(),
        )
        .unwrap();
        let launcher = protected.launcher.clone();
        assert_eq!(launcher, share.join("Work item.lwfile"));
        assert!(!source.exists());
        let saved = b"synthetic report, saved by the editor".repeat(100);

        let mut slot: Option<UnlockedSession> = None;
        let mut mount_points = Vec::new();
        let outcome = panic::catch_unwind(AssertUnwindSafe(|| {
            let session = slot.insert(unlock(&ctx, request(&launcher, password())).unwrap());
            let mount_point = session.mount_point.clone();
            mount_points.push(mount_point.clone());
            assert_eq!(session.kind, ItemKind::File);
            let file = session.primary_file.clone().expect("the file is on the mount");
            assert_eq!(file, mount_point.join("Quarterly report.docx"));
            assert!(fs::symlink_metadata(&file).unwrap().is_file());
            assert_eq!(fs::read(&file).unwrap(), b"synthetic report, first draft");
            // Only the content folder is mounted.
            let names: Vec<String> =
                fs::read_dir(&mount_point).unwrap().map(|e| e.unwrap().file_name().into_string().unwrap()).collect();
            assert_eq!(names, ["Quarterly report.docx"]);
            assert!(!mount_point.join(".lockwell").exists());
            assert!(!mount_point.join("..").join(".lockwell").join("item.json").exists());
            // Nothing on an unlocked Lockwell drive can be protected again. Windows knows the
            // drive by its label. On macOS and Linux it's a folder in Lockwell's mount root,
            // which the location check refuses.
            #[cfg(windows)]
            assert_eq!(lockwell_storage::fsx::volume_label(&file).unwrap().as_deref(), Some(VOLUME_NAME));
            assert_eq!(
                crate::selection::preflight_file(&ctx, &file).map(|_| ()).map_err(|e| e.code),
                Err(ErrorCode::InvalidSelection),
                "a file on the Lockwell drive"
            );

            // The editor's save: a temp file renamed over the file, and its lock file.
            let temp = mount_point.join("~WRL0001.tmp");
            fs::write(&temp, &saved).unwrap();
            fs::rename(&temp, &file).unwrap();
            fs::write(mount_point.join("~$Quarterly report.docx"), b"synthetic lock file").unwrap();
            assert_eq!(fs::read(&file).unwrap(), saved);

            // Lock is refused while the file is open.
            let held = fs::File::open(&file).unwrap();
            let (session, error) = match lock(&ctx, slot.take().unwrap()) {
                LockResult::Busy { session, error } => (slot.insert(session), error),
                LockResult::NeedsAttention { session, error } => {
                    slot = Some(session);
                    panic!("lock needs attention: {error}");
                }
                LockResult::EngineGone { error, .. }
                | LockResult::WritesUnconfirmed { error, .. }
                | LockResult::ClaimKept { error, .. } => panic!("the session ended: {error}"),
                LockResult::Locked { .. } => panic!("lock must refuse while the file is open"),
            };
            assert_eq!(error.code, ErrorCode::OpenHandles);
            session.verify_claim().unwrap();
            assert!(mount_visible(&mount_point));
            drop(held);
            let LockResult::Locked { .. } = lock(&ctx, slot.take().unwrap()) else {
                panic!("lock must succeed once the file is closed")
            };
            assert_mount_gone(&mount_point);
            assert!(claim(&ctx, &launcher).is_free());
        }));
        if let Some(session) = slot.take() {
            lock_for_cleanup(&ctx, session);
        }
        for mount_point in &mount_points {
            assert_mount_gone(mount_point);
        }
        if let Err(failure) = outcome {
            panic::resume_unwind(failure);
        }

        // Remove protection: the original name comes back from inside the vault.
        let restored = crate::restore::remove_protection(
            &ctx,
            crate::restore::RemoveProtectionRequest {
                launcher: launcher.clone(),
                password: password(),
                destination_name: None,
                delete_package: true,
                acknowledged_plaintext: true,
                skip_damaged: false,
            },
            &mut NoProgress,
            &CancelToken::new(),
        )
        .unwrap();
        assert_eq!(restored.restored, source);
        assert_eq!(fs::read(&source).unwrap(), saved);
        let extras = share.join("Quarterly report.docx.lockwell-extra-files");
        assert_eq!(restored.extra_files.as_deref(), Some(extras.as_path()));
        assert_eq!(fs::read(extras.join("~$Quarterly report.docx")).unwrap(), b"synthetic lock file");
        let mut names: Vec<String> =
            fs::read_dir(&share).unwrap().map(|e| e.unwrap().file_name().into_string().unwrap()).collect();
        names.sort();
        assert_eq!(names, ["Quarterly report.docx", "Quarterly report.docx.lockwell-extra-files"]);
        assert!(ctx.journal.list().unwrap().is_empty());
    }
}
