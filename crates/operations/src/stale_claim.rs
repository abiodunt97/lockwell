//! Guided recovery of a stale claim (plan section 7.2, recovery runbook section 8).
//!
//! A crash, a killed controller or a reboot while an item is unlocked (or while it's being
//! changed) leaves its claim on the share, and every later open says `ITEM_BUSY`. Nothing
//! clears a claim by itself: no timeout, heartbeat or process check ever takes one over.
//! [`clear_stale_claim`] is the explicit step a person runs after making sure that no
//! device still has the item open.
//!
//! Before anything changes, it checks:
//!
//! 1. The user confirmed that no other device has the item open (`INVALID_SELECTION`
//!    without it). Other devices can't be checked from here.
//! 2. The package has no shared operation marker, and this computer's journal has no
//!    unfinished operation for it (`RECOVERY_REQUIRED`). Those are finished with `pending`
//!    and `recover`, whose recovery releases the claim the operation took itself. A marker
//!    that can't be read at all (damaged on the share, so no device can match it to its
//!    operation) is the exception: it's reported, and the same confirmed clear removes it
//!    too, before the claim. Otherwise nothing could ever open the item again. The other
//!    exception is a readable marker that this computer's journal knows nothing about: the
//!    operation ran on another computer, or the item came from a backup made in the middle of
//!    one. Only that computer can finish it. If it's gone, nothing else could open the item,
//!    so the marker is reported with what the operation left behind, and the confirmed clear
//!    removes it too, when the request names that same operation. It changes nothing else:
//!    leftovers stay, and a package that a remove protection had moved aside for deletion is
//!    put back at its place. If that computer comes back, its recovery finds the marker gone
//!    and closes its record without touching anything ([`crate::maintenance::cleared_elsewhere`]).
//! 3. This controller isn't using the item: no unlocked session, and no unlock or lock
//!    running (`ITEM_BUSY`). Locking it releases its claim.
//! 4. No Lockwell drive (Windows) or mount folder (macOS, Linux) is left on this computer
//!    that this controller can't account for (`ITEM_BUSY`). After a controller stops, its
//!    worker keeps the drive while files on it are open and exits once it could unmount.
//!    Which vault a leftover drive belongs to can't be told, so any of them stops the clear.
//! 5. The claim on the share is still exactly the one the user was shown
//!    ([`coordination::clear_stale`], `ITEM_BUSY` otherwise), so a claim that changed in
//!    between, such as a new unlock on another device, is never cleared.
//! 6. Nothing in the claim was written recently (`ITEM_BUSY`), whatever state the claim is
//!    in. A device with the item unlocked writes its heartbeat when it unlocks and then every
//!    25 to 30 seconds, so a claim or heartbeat from the last [`RECENT_HEARTBEAT_SECS`]
//!    seconds means a device may be using the item right now, or still taking the claim. The
//!    age is taken by the share's clock: each time of the claim folder, its record and its
//!    heartbeat is compared with that of a probe file written next to the claim just now
//!    ([`coordination::claim_ages_on_share`]), so a holder whose clock is wrong can't hide, and
//!    a claim whose record is missing or can't be read (a newer Lockwell's, say) counts too.
//!    The times written inside the claim and its heartbeat count as well, compared with this
//!    computer's clock. Each time is judged on its own, so one that's far in the future (a
//!    clock that was wrong) never hides another that's recent. Any of them being recent stops
//!    the clear, and so does a heartbeat that can't be read at all (try again). An old or
//!    missing heartbeat proves nothing either way (the device may be asleep), so it never
//!    allows a clear by itself: the confirmation still decides. With another computer's marker,
//!    the time the marker was last written counts as well: an operation writes it at every
//!    phase.
//!
//! [`clear_stale_conversion_claim`] does the same for the claim that lets only 1 protect
//! run at a time in a folder (`.lockwell-data/.conversion/claim`), which a protect that
//! stopped while taking it can leave without a readable record. Its checks are listed there.
//!
//! Clearing is 1 step (the claim folder is renamed to a tombstone, checked and deleted), so
//! there's nothing to resume after a crash and it isn't journaled. A leftover
//! `claim.released-*` tombstone is harmless. Every clear is logged as a warning.

use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use lockwell_coordinator::{self as coordination, ClaimStatus, TxnMarker};
use lockwell_core::error::is_network_error;
use lockwell_core::layout::{RESERVED_DATA_DIR, STAGING_DIR_PREFIX, path_tag};
use lockwell_core::{ErrorCode, LwError, LwResult, OperationId, OperationKind, PackageId, PackageLayout, SessionId};
use lockwell_descriptor::{MAX_ALIAS_SCAN_ENTRIES, ResolvedPackage};
use lockwell_storage::fsx;

use crate::context::OpContext;
use crate::journal::JournalRecord;
use crate::selection::{check_directory_chain, exists};

/// A claim heartbeat younger than this, in seconds, stops a clear: the device holding the
/// claim was running Lockwell with the item unlocked moments ago. Devices write it every 25
/// to 30 seconds while an item is unlocked.
pub const RECENT_HEARTBEAT_SECS: u64 = 180;

/// A heartbeat time further in the future than this is a clock that's wrong, not a
/// heartbeat. It's shown, but it doesn't stop a clear by itself.
const CLOCK_SKEW_SECS: u64 = 300;

/// What this computer knows about its own use of Lockwell items. The controller fills it
/// in from its session registry and the drives it can see.
#[derive(Debug, Clone, Default)]
pub struct LocalUse {
    /// Items this controller has unlocked, or is unlocking or locking right now.
    pub sessions: Vec<LocalSession>,
    /// Lockwell mounts on this computer that no session of this controller accounts for,
    /// such as a drive kept by the worker of a controller that stopped.
    pub unexplained_mounts: Vec<PathBuf>,
}

/// An item this controller is using.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LocalSession {
    pub package_id: PackageId,
    /// `None` while the unlock is still running.
    pub session_id: Option<SessionId>,
}

/// A launcher and the claim on its package, as it was read.
#[derive(Debug, Clone)]
pub struct ClaimReport {
    pub launcher: PathBuf,
    pub display_name: String,
    pub package_id: PackageId,
    pub claim: ClaimStatus,
    /// When the device holding the claim last wrote its heartbeat (Unix time, that
    /// device's clock). `None` when it never did or it can't be read.
    pub last_seen_unix: Option<u64>,
    /// Why the package's operation marker can't be read, when it's damaged. Clearing the
    /// claim clears the damaged marker too.
    pub damaged_marker: Option<String>,
    /// The marker of an operation that didn't finish and that this computer has no record of.
    /// Clearing the claim clears it too, when the request names it.
    pub abandoned: Option<TxnMarker>,
    /// What that operation left next to the launcher or in the data folder. Never touched.
    pub leftovers: Vec<PathBuf>,
}

/// A request to clear the claim of `launcher`.
#[derive(Debug, Clone)]
pub struct ClearClaimRequest {
    pub launcher: PathBuf,
    /// The claim exactly as the user was shown it (from [`inspect_stale_claim`]).
    pub observed: ClaimStatus,
    /// The user confirmed that no device has the item open.
    pub confirmed: bool,
    /// The operation of [`ClaimReport::abandoned`], when the user was shown one.
    pub abandoned: Option<OperationId>,
}

/// Result of [`clear_stale_claim`].
#[derive(Debug, Clone)]
pub struct ClearedClaim {
    /// The item, with the claim as it was before it was cleared.
    pub report: ClaimReport,
    /// False when the claim was already gone, so there was nothing to clear.
    pub cleared: bool,
}

/// Read the claim of `launcher` for the guided recovery. Refuses what [`clear_stale_claim`]
/// would refuse (checks 2 to 4 of the module docs), so nobody is asked to confirm something
/// that can't be done. A free claim is reported, not refused: there's nothing to clear.
/// Read-only.
pub fn inspect_stale_claim(ctx: &OpContext, launcher: &Path, local: &LocalUse) -> LwResult<ClaimReport> {
    let target = resolve_target(launcher)?;
    let (claim, marker) = check_unused_here(ctx, &target.item, local)?;
    report(&target, claim, &marker)
}

/// The item a clear is about.
struct Target {
    /// Its package where it is now.
    item: ResolvedPackage,
    /// Set when a remove protection had moved the package aside for deletion and nothing of it
    /// was deleted yet: where it belongs. `item.layout` is then the folder it was moved to.
    belongs_at: Option<PathBuf>,
}

/// [`resolve_item`], or the same item with its package where an unfinished remove protection
/// moved it ([`find_aside`]).
fn resolve_target(launcher: &Path) -> LwResult<Target> {
    let classified = lockwell_descriptor::classify(launcher)?;
    check_directory_chain(&classified.parent)?;
    match lockwell_descriptor::load(&classified.path) {
        Ok(item) => Ok(Target { item, belongs_at: None }),
        Err(error) if error.code == ErrorCode::PayloadMissing => {
            let (launcher, descriptor) = lockwell_descriptor::read_launcher(&classified.path)?;
            let layout = PackageLayout::new(&launcher.parent, descriptor.package_id);
            let Some((aside, _)) = find_aside(&layout, descriptor.package_id)? else {
                return Err(error);
            };
            let belongs_at = Some(layout.package_dir.clone());
            let item = ResolvedPackage { launcher, descriptor, layout: aside, coordination_present: true };
            Ok(Target { item, belongs_at })
        }
        Err(error) => Err(error),
    }
}

/// The package `package_id` where a remove protection moved it before it deleted it
/// (`.lockwell-data/.deleting-<operation>`), as a layout, with that operation's marker.
/// `None` unless the marker is still there and names this package. The deletion removes the
/// marker before anything else, so a package that has it is whole.
pub(crate) fn find_aside(
    layout: &PackageLayout,
    package_id: PackageId,
) -> LwResult<Option<(PackageLayout, TxnMarker)>> {
    if exists(&layout.package_dir)? || !exists(&layout.data_root)? {
        return Ok(None);
    }
    check_directory_chain(&layout.data_root)?;
    for name in names_in(&layout.data_root)? {
        let Some(operation) = name.strip_prefix(crate::restore::DELETING_PREFIX) else { continue };
        let package_dir = layout.data_root.join(&name);
        let coordination_dir = package_dir.join(lockwell_core::layout::COORDINATION_DIR);
        if check_directory_chain(&coordination_dir).is_err() {
            continue;
        }
        let Ok(Some(marker)) = coordination::read_txn_marker(&coordination_dir) else { continue };
        if marker.kind == OperationKind::RemoveProtection
            && marker.package_id == Some(package_id)
            && marker.operation_id.to_canonical() == operation
        {
            let aside = PackageLayout {
                vault_dir: package_dir.join(lockwell_core::layout::VAULT_DIR),
                claim_dir: coordination_dir.join(lockwell_core::layout::CLAIM_DIR),
                txn_marker: coordination_dir.join(lockwell_core::layout::TXN_MARKER_FILE),
                coordination_dir,
                package_dir,
                ..layout.clone()
            };
            return Ok(Some((aside, marker)));
        }
    }
    Ok(None)
}

/// The Unicode names in `dir`, up to [`MAX_ALIAS_SCAN_ENTRIES`].
fn names_in(dir: &Path) -> LwResult<Vec<String>> {
    let failed = |e: &std::io::Error| fsx::map_io_error(ErrorCode::PathUnsafe, "listing the item's folder", e);
    let mut names = Vec::new();
    for entry in std::fs::read_dir(dir).map_err(|e| failed(&e))?.take(MAX_ALIAS_SCAN_ENTRIES) {
        if let Ok(name) = entry.map_err(|e| failed(&e))?.file_name().into_string() {
            names.push(name);
        }
    }
    Ok(names)
}

/// What `operation` left in the item's folder or in the data folder, by the operation ID in
/// the names: the original a protect set aside, the folder a remove protection restored into,
/// a package being built or deleted.
fn leftovers(item: &ResolvedPackage, operation: OperationId) -> LwResult<Vec<PathBuf>> {
    let id = operation.to_canonical();
    let mut found = Vec::new();
    for dir in [&item.launcher.parent, &item.layout.data_root] {
        for name in names_in(dir)? {
            let ours = name.ends_with(&id)
                && (lockwell_core::layout::is_reserved_name(&name)
                    || name.starts_with(STAGING_DIR_PREFIX)
                    || name.starts_with(crate::restore::DELETING_PREFIX));
            if ours {
                found.push(dir.join(name));
            }
        }
    }
    found.sort();
    Ok(found)
}

/// The operation marker of an item nothing here is using.
enum Marker {
    Absent,
    /// It can't be read: why.
    Damaged(String),
    /// Of an operation this computer has no record of.
    Abandoned(TxnMarker),
}

/// Clear a stale claim after the user confirmed that no device has the item open. Runs
/// every check of the module docs first. A claim that's already gone is reported with
/// `cleared: false`. Never runs by itself and never on a timeout: only this explicit call
/// removes a claim this computer doesn't hold.
pub fn clear_stale_claim(ctx: &OpContext, request: ClearClaimRequest, local: &LocalUse) -> LwResult<ClearedClaim> {
    if !request.confirmed {
        return Err(LwError::new(
            ErrorCode::InvalidSelection,
            "clearing a claim needs a confirmation that no device has the item open. Nothing was cleared",
        ));
    }
    let target = resolve_target(&request.launcher)?;
    let item = &target.item;
    let (current, marker) = check_unused_here(ctx, item, local)?;
    let report = report(&target, request.observed, &marker)?;
    if current.is_free() && matches!(marker, Marker::Absent) {
        return Ok(ClearedClaim { report, cleared: false });
    }
    if let Marker::Abandoned(found) = &marker
        && request.abandoned != Some(found.operation_id)
    {
        // Not the one the user was shown, or an older client that shows none.
        return Err(unfinished(&item.launcher.display_name, found, ""));
    }
    let mut age = recent_claim(item, &current)?;
    if age.is_none() && matches!(marker, Marker::Abandoned(_)) {
        age = coordination::marker_age_on_share(&item.layout.coordination_dir)?.and_then(recent);
    }
    if let Some(age) = age {
        return Err(LwError::new(
            ErrorCode::ItemBusy,
            format!(
                "the claim on {} was written {age} seconds ago, so a device may be using the item right now. Lock \
                 it on that device. If that device is off or stopped, wait 3 minutes and try again. Nothing was \
                 cleared",
                item.launcher.display_name
            ),
        ));
    }
    // A package moved aside for deletion goes back first. If this stops right after, the item
    // is at its place with its marker, and the same clear can run again.
    let moved_back;
    let coordination_dir = match &target.belongs_at {
        None => &item.layout.coordination_dir,
        Some(place) => {
            crate::protect::rename(&item.layout.package_dir, place)?;
            tracing::warn!(
                package = %path_tag(place),
                "a package that an abandoned remove protection had moved aside was put back by guided recovery"
            );
            moved_back = place.join(lockwell_core::layout::COORDINATION_DIR);
            &moved_back
        }
    };
    if let Marker::Abandoned(found) = &marker {
        coordination::clear_txn_marker(coordination_dir, found.operation_id)?;
        tracing::warn!(
            package = %path_tag(&item.layout.package_dir),
            operation = %found.operation_id,
            kind = found.kind.as_str(),
            phase = %found.phase,
            "the marker of an operation this computer doesn't know was cleared by guided recovery after the user confirmed that no device uses the item"
        );
    }
    if matches!(marker, Marker::Damaged(_)) {
        // Refuses with ITEM_BUSY, changing nothing, if the marker became readable meanwhile.
        coordination::clear_unreadable_txn_marker(coordination_dir)?;
        tracing::warn!(
            package = %path_tag(&item.layout.package_dir),
            "a damaged operation marker was cleared by guided recovery after the user confirmed that no device uses the item"
        );
    }
    if current.is_free() {
        return Ok(ClearedClaim { report, cleared: true });
    }
    // Refuses with ITEM_BUSY, and changes nothing, unless the claim is still exactly the
    // one the user was shown.
    coordination::clear_stale(coordination_dir, &report.claim)?;
    let (purpose, created_at_unix) = match &report.claim {
        ClaimStatus::Held(info) => (info.purpose.as_str(), info.created_at_unix),
        _ => ("unknown", 0),
    };
    tracing::warn!(
        package = %path_tag(&item.layout.package_dir),
        purpose,
        created_at_unix,
        "a stale claim was cleared by guided recovery after the user confirmed that no device has the item open"
    );
    Ok(ClearedClaim { report, cleared: true })
}

fn report(target: &Target, claim: ClaimStatus, marker: &Marker) -> LwResult<ClaimReport> {
    let item = &target.item;
    let (damaged_marker, abandoned) = match marker {
        Marker::Absent => (None, None),
        Marker::Damaged(why) => (Some(why.clone()), None),
        Marker::Abandoned(marker) => (None, Some(marker.clone())),
    };
    let mut left = match &abandoned {
        Some(marker) => leftovers(item, marker.operation_id)?,
        None => Vec::new(),
    };
    // The package itself isn't left over: clearing puts it back.
    if target.belongs_at.is_some() {
        left.retain(|path| *path != item.layout.package_dir);
    }
    Ok(ClaimReport {
        launcher: item.launcher.path.clone(),
        display_name: item.launcher.display_name.clone(),
        package_id: item.descriptor.package_id,
        last_seen_unix: heartbeat_of(item, &claim),
        damaged_marker,
        abandoned,
        leftovers: left,
        claim,
    })
}

/// The refusal for an operation on the item `name` that didn't finish and that has to be
/// recovered first.
fn unfinished(name: &str, marker: &TxnMarker, where_: &str) -> LwError {
    LwError::new(
        ErrorCode::RecoveryRequired,
        format!(
            "{} operation {} on {name} didn't finish{where_} (phase {}). Recover that operation first (lockwell \
             pending, then lockwell recover). Its recovery releases the claim it took. Nothing was cleared",
            marker.kind.as_str(),
            marker.operation_id,
            marker.phase
        ),
    )
}

/// True when this computer's journal has a record of `operation` or of any operation on
/// `package_id`. A record that can't be read counts when a newer Lockwell wrote it, because
/// that version can finish it. A damaged one doesn't: no version can.
pub(crate) fn known_here(ctx: &OpContext, operation: OperationId, package_id: PackageId) -> LwResult<bool> {
    let name = format!("{}.json", operation.to_canonical());
    Ok(ctx.journal.list()?.iter().any(|entry| match entry {
        Ok(record) => record.operation_id == operation || record.package_id == Some(package_id),
        Err((path, error)) => {
            error.code == ErrorCode::UnsupportedFormat && path.file_name().is_some_and(|file| file == name.as_str())
        }
    }))
}

/// The heartbeat time of `claim`, when the heartbeat on the share belongs to it.
fn heartbeat_of(item: &ResolvedPackage, claim: &ClaimStatus) -> Option<u64> {
    let ClaimStatus::Held(info) = claim else {
        return None;
    };
    match coordination::read_heartbeat(&item.layout.coordination_dir) {
        Ok(Some(beat)) if beat.token.ct_eq(&info.token) => Some(beat.updated_at_unix),
        _ => None,
    }
}

/// Seconds since the claim was last written, when that's under [`RECENT_HEARTBEAT_SECS`]
/// (check 6 of the module docs), whatever state the claim is in: a live unlock that hasn't
/// written its first heartbeat yet, a claim whose record is missing or can't be read (one
/// made by a newer Lockwell, say) and a heartbeat that can't be parsed all count. By the
/// share's clock: the claim folder, its record and its heartbeat. By the times written
/// inside: the claim's creation and its heartbeat. Each time is judged on its own, so one far
/// in the future never hides a recent one. A heartbeat that can't be read at
/// all says nothing either way, so the clear waits (`ITEM_BUSY`, try again). Writing the
/// clock probe can fail like any write to the share: then nothing is cleared either.
fn recent_claim(item: &ResolvedPackage, claim: &ClaimStatus) -> LwResult<Option<u64>> {
    let dir = &item.layout.coordination_dir;
    if let Some(age) = coordination::claim_ages_on_share(dir)?.into_iter().find_map(recent) {
        return Ok(Some(age));
    }
    let ClaimStatus::Held(info) = claim else {
        return Ok(None);
    };
    let beat = match coordination::read_heartbeat(dir) {
        Ok(Some(beat)) if beat.token.ct_eq(&info.token) => Some(beat.updated_at_unix),
        Ok(_) => None,
        // Damaged content: its file time above is what's known.
        Err(error) if error.code == ErrorCode::RecoveryRequired => None,
        Err(error) => {
            return Err(LwError::new(
                ErrorCode::ItemBusy,
                format!(
                    "the claim's heartbeat couldn't be read ({}: {}), so Lockwell can't tell whether a device is \
                     using the item. Try again in a moment. Nothing was cleared",
                    error.code, error.message
                ),
            ));
        }
    };
    Ok([Some(info.created_at_unix), beat].into_iter().flatten().filter_map(age_by_local_clock).find_map(recent))
}

/// `age` in seconds, when that's recent: under [`RECENT_HEARTBEAT_SECS`], or ahead by no
/// more than [`CLOCK_SKEW_SECS`] (counted as 0). Further ahead is a clock that's wrong.
fn recent(age: i64) -> Option<u64> {
    (-(CLOCK_SKEW_SECS as i64)..RECENT_HEARTBEAT_SECS as i64).contains(&age).then_some(age.max(0) as u64)
}

/// Seconds since `unix`, a time written by another device, by this computer's clock.
fn age_by_local_clock(unix: u64) -> Option<i64> {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs();
    Some(i64::try_from(now).unwrap_or(i64::MAX) - i64::try_from(unix).unwrap_or(i64::MAX))
}

/// Checks 2 to 4 of the module docs. Returns the claim as it is now, and why the operation
/// marker can't be read when it's damaged.
fn check_unused_here(ctx: &OpContext, item: &ResolvedPackage, local: &LocalUse) -> LwResult<(ClaimStatus, Marker)> {
    let name = &item.launcher.display_name;
    let package_id = item.descriptor.package_id;
    let coordination_dir = &item.layout.coordination_dir;
    let marker = match coordination::read_txn_marker(coordination_dir) {
        Ok(Some(marker)) if known_here(ctx, marker.operation_id, package_id)? => {
            return Err(unfinished(name, &marker, " on this computer"));
        }
        Ok(Some(marker)) => Marker::Abandoned(marker),
        Ok(None) => Marker::Absent,
        // Malformed, empty or too large: no device can match it to its operation.
        Err(error) if error.code == ErrorCode::RecoveryRequired => Marker::Damaged(error.message),
        Err(error) => return Err(error),
    };
    // A journal file that can't be read can't be matched to a package. `pending` lists it.
    for record in ctx.journal.list()?.into_iter().flatten() {
        if record.package_id == Some(package_id) {
            let marker = TxnMarker::new(record.operation_id, record.kind, &record.phase, record.package_id)?;
            return Err(unfinished(name, &marker, " on this computer"));
        }
    }
    let claim = coordination::inspect(coordination_dir)?;
    let claimed_by = match &claim {
        ClaimStatus::Held(info) => info.session_id,
        _ => None,
    };
    if let Some(session) = local
        .sessions
        .iter()
        .find(|session| session.package_id == package_id || (claimed_by.is_some() && session.session_id == claimed_by))
    {
        let what = match session.session_id {
            Some(id) => format!(
                "{name} is unlocked on this computer (session {id}). Lock it with lockwell lock, which releases \
                 its claim"
            ),
            None => format!("{name} is being unlocked on this computer right now"),
        };
        return Err(LwError::new(ErrorCode::ItemBusy, format!("{what}. Nothing was cleared")));
    }
    if claim.is_free() {
        return Ok((claim, marker));
    }
    if !local.unexplained_mounts.is_empty() {
        let drives: Vec<String> = local.unexplained_mounts.iter().map(|path| path.display().to_string()).collect();
        return Err(LwError::new(
            ErrorCode::ItemBusy,
            format!(
                "a Lockwell drive is still mounted on this computer ({}) and Lockwell can't tell which item it \
                 belongs to. Its worker may still be writing to {name}. Close the programs that use it and wait \
                 until it's gone, then try again. Nothing was cleared",
                drives.join(", ")
            ),
        ));
    }
    Ok((claim, marker))
}

/// The claim on a folder that lets only 1 protect run in it at a time
/// (`<folder>/.lockwell-data/.conversion/claim`), as it was read for the guided clear.
#[derive(Debug, Clone)]
pub struct ConversionClaimReport {
    /// The folder protects run in: the one that holds `.lockwell-data`.
    pub folder: PathBuf,
    pub claim: ClaimStatus,
    /// An unfinished protect of this computer that took the claim, when `folder` is its folder
    /// renamed or moved on the same disk: its operation and the folder its journal recorded.
    /// The confirmed clear then points that operation at `folder` instead of clearing the
    /// claim, so its recovery runs here. `None` otherwise.
    pub moved_protect: Option<(OperationId, PathBuf)>,
}

/// A request to clear the protect claim of `folder`.
#[derive(Debug, Clone)]
pub struct ClearConversionClaimRequest {
    pub folder: PathBuf,
    /// The claim exactly as the user was shown it (from [`inspect_conversion_claim`]).
    pub observed: ClaimStatus,
    /// The user confirmed that no device is protecting anything in the folder.
    pub confirmed: bool,
}

/// Result of [`clear_stale_conversion_claim`].
#[derive(Debug, Clone)]
pub struct ClearedConversionClaim {
    /// The folder, with the claim as it was before it was cleared.
    pub report: ConversionClaimReport,
    /// False when the claim was already gone, so there was nothing to clear.
    pub cleared: bool,
}

/// Read the protect claim of `folder` for the guided clear. Refuses what
/// [`clear_stale_conversion_claim`] would refuse before it looks at the claim's age. A free
/// claim is reported, not refused. Read-only. A claim of an unfinished protect of this
/// computer whose folder was renamed or moved to `folder` is reported with
/// [`ConversionClaimReport::moved_protect`]: the confirmed clear points that protect here.
pub fn inspect_conversion_claim(ctx: &OpContext, folder: &Path) -> LwResult<ConversionClaimReport> {
    let (claim, moved_protect) = check_conversion_unused_here(ctx, folder, false)?;
    Ok(ConversionClaimReport { folder: folder.to_path_buf(), claim, moved_protect })
}

/// Clear the protect claim of a folder after the user confirmed that no device is
/// protecting anything in it. A protect that stopped while it was taking the claim (a full
/// disk, a lost network, a crash) can leave one whose record is missing or damaged, which no
/// protect can match and remove, so every later protect in the folder says `ITEM_BUSY`.
///
/// It refuses, and changes nothing, when:
///
/// * the user didn't confirm (`INVALID_SELECTION`),
/// * a protect, its recovery, a password change or a restore runs on this computer right
///   now (`ITEM_BUSY`, from the local conversion lock, which it holds until it's done),
/// * this computer's journal has an unfinished protect in the folder, or the operation the
///   claim names (`RECOVERY_REQUIRED`): its recovery releases a claim that's its own. A
///   protect whose folder was renamed or moved here on the same disk is pointed at it
///   instead, so its recovery runs here ([`follow_moved_folder`]). That's the only change,
///   and the error says so,
/// * the claim or anything in its folder was written less than [`RECENT_HEARTBEAT_SECS`]
///   seconds ago, by the share's clock (a probe file, as for item heartbeats) or by the times
///   written in the claim and its heartbeat (`ITEM_BUSY`): a protect may be starting or
///   running on another device,
/// * the claim isn't exactly the one the user was shown (`ITEM_BUSY`).
///
/// A claim without a readable record counts as left behind once it's old enough. So does a
/// readable one: protects write no heartbeat, so its age is all there is, and the
/// confirmation decides, as for item claims. A protect on another device that still runs
/// stops when it finds its claim gone, and its own recovery finishes or undoes it.
pub fn clear_stale_conversion_claim(
    ctx: &OpContext,
    request: ClearConversionClaimRequest,
) -> LwResult<ClearedConversionClaim> {
    if !request.confirmed {
        return Err(LwError::new(
            ErrorCode::InvalidSelection,
            "clearing a protect claim needs a confirmation that no device is protecting anything in the folder. \
             Nothing was cleared",
        ));
    }
    // No protect or recovery can start on this computer until the clear is done.
    let _local_lock = ctx.journal.lock_conversion()?;
    let (current, _) = check_conversion_unused_here(ctx, &request.folder, true)?;
    let report = ConversionClaimReport { folder: request.folder.clone(), claim: request.observed, moved_protect: None };
    if current.is_free() {
        return Ok(ClearedConversionClaim { report, cleared: false });
    }
    let dir = conversion_dir(&request.folder);
    if let Some(age) = recent_conversion_claim(&dir, &current)? {
        return Err(LwError::new(
            ErrorCode::ItemBusy,
            format!(
                "the protect claim in {} was written {age} seconds ago, so a protect may be starting or running \
                 there. Let it finish, or if it stopped, wait 3 minutes and try again. Nothing was cleared",
                request.folder.display()
            ),
        ));
    }
    // Refuses with ITEM_BUSY, and changes nothing, unless the claim is still exactly the
    // one the user was shown.
    coordination::clear_stale(&dir, &report.claim)?;
    let (state, operation) = match &report.claim {
        ClaimStatus::Held(info) => ("held", info.operation_id.map(|op| op.to_string())),
        ClaimStatus::Incomplete => ("incomplete", None),
        ClaimStatus::Unreadable(_) => ("unreadable", None),
        ClaimStatus::Free => ("free", None),
    };
    tracing::warn!(
        folder = %path_tag(&request.folder),
        state,
        operation = operation.as_deref().unwrap_or("unknown"),
        "a protect claim was cleared by guided recovery after the user confirmed that no device is protecting \
         anything in the folder"
    );
    Ok(ClearedConversionClaim { report, cleared: true })
}

fn conversion_dir(folder: &Path) -> PathBuf {
    folder.join(RESERVED_DATA_DIR).join(crate::protect::CONVERSION_COORDINATION)
}

/// The checks of [`clear_stale_conversion_claim`] that don't need the claim's age. Returns
/// the claim as it is now, and the unfinished protect whose folder was moved here, if any.
/// With `clearing` (the confirmed clear, which holds the local conversion lock), that protect
/// is pointed at `folder` instead, and the error says so.
fn check_conversion_unused_here(
    ctx: &OpContext,
    folder: &Path,
    clearing: bool,
) -> LwResult<(ClaimStatus, Option<(OperationId, PathBuf)>)> {
    if !folder.is_absolute() {
        return Err(LwError::new(ErrorCode::InvalidSelection, "give the folder as an absolute path"));
    }
    check_directory_chain(folder)?;
    let unfinished = |record: &JournalRecord| {
        LwError::new(
            ErrorCode::RecoveryRequired,
            format!(
                "protect operation {} in {} didn't finish on this computer (phase {}). Recover it first (lockwell \
                 pending, then lockwell recover). Its recovery releases the claim it took. Nothing was cleared",
                record.operation_id,
                record.parent.display(),
                record.phase
            ),
        )
    };
    // A journal file that can't be read can't be matched to anything. `pending` lists it.
    let records: Vec<_> = ctx.journal.list()?.into_iter().flatten().collect();
    if let Some(record) = records.iter().find(|record| record.kind == OperationKind::Protect && record.parent == folder)
    {
        return Err(unfinished(record));
    }
    let data_root = folder.join(RESERVED_DATA_DIR);
    if !exists(&data_root)? {
        return Ok((ClaimStatus::Free, None));
    }
    check_directory_chain(&data_root)?;
    let dir = conversion_dir(folder);
    if exists(&dir)? {
        check_directory_chain(&dir)?;
    }
    let claim = coordination::inspect(&dir)?;
    if let ClaimStatus::Held(info) = &claim
        && let Some(record) = records.iter().find(|record| Some(record.operation_id) == info.operation_id)
    {
        return match moved_here(record, folder, info) {
            Moved::Here if clearing => Err(follow_moved_folder(ctx, record, folder)?),
            Moved::Here => Ok((claim.clone(), Some((record.operation_id, record.parent.clone())))),
            Moved::Unsure(why) => Err(LwError::new(
                ErrorCode::RecoveryRequired,
                format!(
                    "protect operation {op} was recorded in {old}, and its claim is in {here}. This may be that \
                     folder, renamed or moved, or a copy of it: {why}. Lockwell points the operation at a new folder \
                     only when the old one is gone from a folder it can reach on the same disk. If {old} is on a \
                     share, reconnect it. If you moved the folder to another disk, move it back. Then run lockwell \
                     recover {op}. Nothing was cleared",
                    op = record.operation_id,
                    old = record.parent.display(),
                    here = folder.display(),
                ),
            )),
            Moved::No => Err(unfinished(record)),
        };
    }
    Ok((claim, None))
}

/// Whether a folder that holds the claim of an unfinished protect is that protect's folder,
/// renamed or moved since.
enum Moved {
    /// Not that protect's claim, or the folder its journal recorded.
    No,
    /// Its folder, renamed or moved on the same disk.
    Here,
    /// Maybe its folder, maybe a copy (a backup carries the claim too). Why it can't be told.
    Unsure(String),
}

/// Whether `folder`, which holds `claim`, is the folder of the unfinished protect `record`,
/// renamed or moved since. The claim's token proves the claim is that protect's, which only
/// it ever had. But a copy of the folder (a backup) carries the token too, and on macOS and
/// Linux a share that isn't mounted reads as "not found", as if its folders were moved. So
/// it's [`Moved::Here`] only when nothing is at the recorded path any more, the folder that
/// held it can be reached, and it's on the same disk as `folder`, and so was the original
/// when it was retired. A rename or a move on one disk keeps all of that.
fn moved_here(record: &JournalRecord, folder: &Path, claim: &coordination::ClaimInfo) -> Moved {
    if record.kind != OperationKind::Protect
        || record.parent == folder
        || !record.claim_token.as_ref().is_some_and(|token| token.ct_eq(&claim.token))
    {
        return Moved::No;
    }
    let old = &record.parent;
    match fsx::lstat(old) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound && !is_network_error(&error) => {}
        Ok(_) => return Moved::Unsure(format!("something is still at {}", old.display())),
        Err(_) => return Moved::Unsure(format!("{} can't be checked right now", old.display())),
    }
    let Some(above) = old.parent().filter(|above| check_directory_chain(above).is_ok()) else {
        return Moved::Unsure(format!("the folder that held {} can't be reached", old.display()));
    };
    let volume = |path: &Path| fsx::lstat(path).ok().and_then(|info| info.file_id).map(|(volume, _)| volume);
    let Some(here) = volume(folder) else {
        return Moved::Unsure(format!("Lockwell can't tell which disk {} is on", folder.display()));
    };
    let original = record.original_file_id.map(|(volume, _)| volume);
    if volume(above) != Some(here) || original.is_some_and(|volume| volume != here) {
        return Moved::Unsure(format!("{} isn't on the same disk as {}", folder.display(), above.display()));
    }
    Moved::Here
}

/// Point the unfinished protect `record`, whose folder was renamed or moved to `folder` on
/// the same disk ([`moved_here`]), at `folder`, so `lockwell recover` finishes it there with
/// all its usual checks. Only the confirmed clear does it, holding the local conversion lock.
/// Changes nothing on the share. Returns the error that says so.
fn follow_moved_folder(ctx: &OpContext, record: &JournalRecord, folder: &Path) -> LwResult<LwError> {
    let mut moved = ctx.journal.load(record.operation_id)?;
    if moved.parent != record.parent {
        return Err(LwError::new(
            ErrorCode::ItemBusy,
            format!("protect operation {} changed meanwhile. Nothing was cleared", record.operation_id),
        ));
    }
    moved.parent = folder.to_path_buf();
    ctx.journal.update(&mut moved)?;
    tracing::warn!(
        folder = %path_tag(folder),
        "an unfinished protect's folder was renamed or moved, so its journal record now points at it"
    );
    Ok(LwError::new(
        ErrorCode::RecoveryRequired,
        format!(
            "protect operation {op} was recorded in {}, but its claim is in {}: the folder was renamed or moved. \
             Lockwell now looks for it there. Recover it (lockwell recover {op}). Its recovery releases the claim it \
             took. Nothing was cleared",
            record.parent.display(),
            folder.display(),
            op = record.operation_id,
        ),
    ))
}

/// Seconds since the protect claim in `dir` was last written, when that's recent: anything
/// in its folder by the share's clock, or the time in its record or heartbeat by this
/// computer's clock.
fn recent_conversion_claim(dir: &Path, claim: &ClaimStatus) -> LwResult<Option<u64>> {
    if let Some(age) = coordination::claim_ages_on_share(dir)?.into_iter().find_map(recent) {
        return Ok(Some(age));
    }
    let ClaimStatus::Held(info) = claim else {
        return Ok(None);
    };
    let beat = match coordination::read_heartbeat(dir) {
        Ok(Some(beat)) if beat.token.ct_eq(&info.token) => Some(beat.updated_at_unix),
        _ => None,
    };
    Ok([Some(info.created_at_unix), beat].into_iter().flatten().filter_map(age_by_local_clock).find_map(recent))
}

/// Test helper: make the claim in `coordination_dir` look written an hour ago, as one a
/// device left behind long before: the times in its record and heartbeat, and the file times
/// of those and of the claim folder (the share's clock). The guided clear refuses a recent
/// claim, so tests of it start from this.
#[cfg(any(test, feature = "testing"))]
pub fn age_claim_for_tests(coordination_dir: &Path) {
    let claim_dir = coordination_dir.join(lockwell_core::layout::CLAIM_DIR);
    let record = claim_dir.join(lockwell_core::layout::CLAIM_FILE);
    let beat = claim_dir.join(coordination::HEARTBEAT_FILE);
    if let Ok(ClaimStatus::Held(mut info)) = coordination::inspect(coordination_dir) {
        info.created_at_unix -= 3600;
        std::fs::write(&record, info.to_json().expect("a claim record")).expect("rewriting the claim record");
        if let Ok(Some(mut heartbeat)) = coordination::read_heartbeat(coordination_dir) {
            heartbeat.updated_at_unix -= 3600;
            let bytes = serde_json::to_vec(&heartbeat).expect("a heartbeat");
            std::fs::write(&beat, bytes).expect("rewriting the heartbeat");
        }
    }
    for path in [beat, record, claim_dir] {
        if path.exists() {
            written_an_hour_ago_for_tests(&path);
        }
    }
}

/// Test helper: set the modification time of `path`, a file or a folder, to an hour ago.
#[cfg(any(test, feature = "testing"))]
pub fn written_an_hour_ago_for_tests(path: &Path) {
    written_at_for_tests(path, SystemTime::now() - std::time::Duration::from_secs(3600));
}

/// Test helper: set the modification time of `path`, a file or a folder, to `time`.
#[cfg(any(test, feature = "testing"))]
pub fn written_at_for_tests(path: &Path, time: SystemTime) {
    let mut options = std::fs::OpenOptions::new();
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        // FILE_WRITE_ATTRIBUTES, and FILE_FLAG_BACKUP_SEMANTICS so a folder opens too.
        options.access_mode(0x100).custom_flags(0x0200_0000);
    }
    #[cfg(not(windows))]
    options.read(true);
    options.open(path).expect("opening to set its time").set_modified(time).expect("setting its time");
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::sync::Arc;

    use lockwell_coordinator::{self as coordination, ClaimIds, ClaimPurpose, TxnMarker};
    use lockwell_core::{
        AccessMode, CancelToken, ErrorCode, NoProgress, OperationId, OperationKind, PackageLayout, Secret,
    };
    use lockwell_engine_api::{MockController, MockEngine, VaultEngine};

    use super::*;
    use crate::context::{EngineFactory, FakePlatform, NoFaults};
    use crate::journal::{Journal, JournalRecord};
    use crate::protect::{OriginalPolicy, ProtectRequest, protect_folder};
    use crate::session::{LockResult, UnlockRequest, UnlockedSession, lock, unlock};

    struct SharedMock(MockController);

    impl EngineFactory for SharedMock {
        fn spawn(&self) -> LwResult<Box<dyn VaultEngine>> {
            Ok(Box::new(MockEngine::with_controller(self.0.clone())))
        }
    }

    fn password() -> Secret {
        Secret::from_string("synthetic stale claim password".into())
    }

    struct Fixture {
        _tmp: tempfile::TempDir,
        ctx: OpContext,
        engine: MockController,
        launcher: PathBuf,
        package_id: PackageId,
        layout: PackageLayout,
    }

    /// A protected synthetic folder with a mock engine that can mount.
    fn fixture() -> Fixture {
        let tmp = tempfile::tempdir().unwrap();
        // macOS temp folders sit under /var, a link Lockwell refuses above an item.
        #[cfg(unix)]
        let root = fs::canonicalize(tmp.path()).unwrap();
        #[cfg(not(unix))]
        let root = lockwell_platform::long_selection_path(tmp.path()).unwrap();
        let engine = MockController::new();
        engine.enable_fake_mount(true);
        let source = root.join("share").join("Stale data");
        fs::create_dir_all(&source).unwrap();
        fs::write(source.join("a.txt"), b"synthetic sample bytes").unwrap();
        let ctx = OpContext {
            engines: Arc::new(SharedMock(engine.clone())),
            journal: Journal::open(&root.join("app").join("journal")).unwrap(),
            platform: Arc::new(FakePlatform::new(&root.join("app").join("mounts"))),
            faults: Arc::new(NoFaults),
            scan_policy: Default::default(),
            device_label: None,
        };
        let outcome = protect_folder(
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
        .unwrap();
        let layout = PackageLayout::new(outcome.launcher.parent().unwrap(), outcome.package_id);
        Fixture { _tmp: tmp, ctx, engine, launcher: outcome.launcher, package_id: outcome.package_id, layout }
    }

    impl Fixture {
        fn unlock(&self) -> UnlockedSession {
            unlock(
                &self.ctx,
                UnlockRequest {
                    launcher: self.launcher.clone(),
                    password: password(),
                    mode: AccessMode::ReadWrite,
                    open_file_manager: false,
                },
            )
            .unwrap()
        }

        /// What a controller that died while the item was unlocked leaves behind, long
        /// enough ago: the session's claim on the share, with nothing on this computer using it.
        fn stale_session_claim(&self) -> ClaimStatus {
            drop(self.unlock());
            let claim = self.age_claim();
            assert!(matches!(claim, ClaimStatus::Held(ref info) if info.purpose == ClaimPurpose::Session));
            claim
        }

        /// Make the claim look written an hour ago: the times in its record and heartbeat,
        /// and the file times of those and of their folder (the share's clock). Returns it.
        fn age_claim(&self) -> ClaimStatus {
            age_claim_for_tests(&self.layout.coordination_dir);
            self.claim()
        }

        fn claim(&self) -> ClaimStatus {
            coordination::inspect(&self.layout.coordination_dir).unwrap()
        }

        fn request(&self, observed: &ClaimStatus) -> ClearClaimRequest {
            ClearClaimRequest {
                launcher: self.launcher.clone(),
                observed: observed.clone(),
                confirmed: true,
                abandoned: None,
            }
        }

        fn clear(&self, observed: &ClaimStatus, local: &LocalUse) -> LwResult<ClearedClaim> {
            clear_stale_claim(&self.ctx, self.request(observed), local)
        }
    }

    fn nothing_local() -> LocalUse {
        LocalUse::default()
    }

    #[test]
    fn a_stale_session_claim_is_cleared_only_after_confirmation() {
        let f = fixture();
        let stale = f.stale_session_claim();
        // While the claim is there, the item can't be opened.
        let busy = unlock(
            &f.ctx,
            UnlockRequest {
                launcher: f.launcher.clone(),
                password: password(),
                mode: AccessMode::ReadWrite,
                open_file_manager: false,
            },
        )
        .err()
        .unwrap();
        assert_eq!(busy.code, ErrorCode::ItemBusy);

        let report = inspect_stale_claim(&f.ctx, &f.launcher, &nothing_local()).unwrap();
        assert_eq!(report.claim, stale);
        assert_eq!(report.display_name, "Stale data");
        assert_eq!(report.package_id, f.package_id);

        // Without the confirmation nothing is cleared.
        let mut unconfirmed = f.request(&report.claim);
        unconfirmed.confirmed = false;
        let error = clear_stale_claim(&f.ctx, unconfirmed, &nothing_local()).unwrap_err();
        assert_eq!(error.code, ErrorCode::InvalidSelection, "{error}");
        assert_eq!(f.claim(), stale);

        let cleared = f.clear(&report.claim, &nothing_local()).unwrap();
        assert!(cleared.cleared);
        assert_eq!(cleared.report.claim, stale, "the report shows the claim that was cleared");
        assert!(f.claim().is_free());
        assert!(!f.layout.coordination_dir.join("claim").exists());

        // The item opens again, and a second clear finds nothing to do.
        let again = f.clear(&report.claim, &nothing_local()).unwrap();
        assert!(!again.cleared, "the claim was already gone");
        let session = f.unlock();
        assert!(matches!(lock(&f.ctx, session), LockResult::Locked { .. }));
        assert!(f.claim().is_free());
    }

    #[test]
    fn an_engine_that_stops_during_a_lock_ends_the_session_and_keeps_the_claim() {
        let f = fixture();
        let session = f.unlock();
        let held = f.claim();
        f.engine.set_exited(true);
        let LockResult::EngineGone { error, .. } = lock(&f.ctx, session) else { panic!("the engine is gone") };
        assert_eq!(error.code, ErrorCode::RecoveryRequired, "{error}");
        assert!(error.message.contains("recover-claim"), "{error}");
        assert_eq!(f.claim(), held, "the claim stays for the guided recovery");
        f.engine.set_exited(false);
        // Nothing on this computer uses the item any more, so the guided recovery can clear it
        // once the claim is old enough.
        let report = inspect_stale_claim(&f.ctx, &f.launcher, &nothing_local()).unwrap();
        assert_eq!(f.clear(&report.claim, &nothing_local()).unwrap_err().code, ErrorCode::ItemBusy);
        f.age_claim();
        let report = inspect_stale_claim(&f.ctx, &f.launcher, &nothing_local()).unwrap();
        assert!(f.clear(&report.claim, &nothing_local()).unwrap().cleared);
        let session = f.unlock();
        assert!(matches!(lock(&f.ctx, session), LockResult::Locked { .. }));
    }

    #[test]
    fn a_damaged_marker_is_reported_and_cleared_with_the_claim() {
        let f = fixture();
        let stale = f.stale_session_claim();
        let marker = f.layout.coordination_dir.join(lockwell_core::layout::TXN_MARKER_FILE);
        fs::write(&marker, b"{ damaged by a sync conflict").unwrap();
        // Opening says how to get out.
        let error = crate::session::inspect_item(&f.ctx, &f.launcher).unwrap_err();
        assert_eq!(error.code, ErrorCode::RecoveryRequired, "{error}");
        assert!(error.message.contains("recover-claim"), "{error}");

        let report = inspect_stale_claim(&f.ctx, &f.launcher, &nothing_local()).unwrap();
        assert!(report.damaged_marker.is_some());
        assert_eq!(report.claim, stale);
        let cleared = f.clear(&report.claim, &nothing_local()).unwrap();
        assert!(cleared.cleared);
        assert!(!marker.exists());
        assert!(f.claim().is_free());
        let session = f.unlock();
        assert!(matches!(lock(&f.ctx, session), LockResult::Locked { .. }));

        // A damaged marker without a claim is cleared the same way.
        fs::write(&marker, b"").unwrap();
        let report = inspect_stale_claim(&f.ctx, &f.launcher, &nothing_local()).unwrap();
        assert!(report.damaged_marker.is_some() && report.claim.is_free());
        assert!(f.clear(&report.claim, &nothing_local()).unwrap().cleared);
        assert!(!marker.exists());
    }

    #[test]
    fn a_claim_with_a_recent_heartbeat_is_never_cleared() {
        let f = fixture();
        // Another device has the item unlocked and its controller wrote a heartbeat just now.
        let session = f.unlock();
        session.heartbeat().unwrap();
        let held = f.claim();
        let report = inspect_stale_claim(&f.ctx, &f.launcher, &nothing_local()).unwrap();
        let seen = report.last_seen_unix.expect("the heartbeat is reported");
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
        assert!(now.abs_diff(seen) < 60, "{seen} vs {now}");

        let error = f.clear(&report.claim, &nothing_local()).unwrap_err();
        assert_eq!(error.code, ErrorCode::ItemBusy, "{error}");
        assert!(error.message.contains("seconds ago"), "{error}");
        assert_eq!(f.claim(), held, "nothing was cleared");
        assert!(matches!(lock(&f.ctx, session), LockResult::Locked { .. }));
    }

    /// Write the claim's heartbeat as a holder whose clock says `written_at_unix` would.
    fn write_heartbeat(f: &Fixture, claim: &ClaimStatus, written_at_unix: u64) -> PathBuf {
        let ClaimStatus::Held(info) = claim else { panic!("no claim to write a heartbeat for") };
        let beat = coordination::Heartbeat {
            schema_version: coordination::CLAIM_SCHEMA_VERSION,
            token: info.token.clone(),
            app_version: lockwell_core::APP_VERSION.into(),
            updated_at_unix: written_at_unix,
        };
        let path = f.layout.coordination_dir.join("claim").join(coordination::HEARTBEAT_FILE);
        fs::write(&path, serde_json::to_vec(&beat).unwrap()).unwrap();
        path
    }

    /// The holder's clock doesn't decide whether its heartbeat is recent: the share's does. A
    /// live holder whose clock is far off still stops a clear, and no probe is left behind.
    #[test]
    fn a_live_holder_with_a_wrong_clock_still_stops_a_clear() {
        let f = fixture();
        let stale = f.stale_session_claim();
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
        for (clock, written) in [("an hour slow", now - 3600), ("an hour fast", now + 3600)] {
            // The holder wrote its heartbeat just now, by its own clock.
            write_heartbeat(&f, &stale, written);
            let error = f.clear(&stale, &nothing_local()).unwrap_err();
            assert_eq!(error.code, ErrorCode::ItemBusy, "{clock}: {error}");
            assert!(error.message.contains("seconds ago"), "{clock}: {error}");
            assert_eq!(f.claim(), stale, "{clock}: nothing was cleared");
        }
        let mut names: Vec<String> = fs::read_dir(&f.layout.coordination_dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        assert_eq!(names, ["claim"], "the clock probe was removed");

        // The share wrote the heartbeat an hour ago, and its content says so too: the holder
        // stopped. The confirmation decides.
        let path = write_heartbeat(&f, &stale, now - 3600);
        let an_hour_ago = SystemTime::now() - std::time::Duration::from_secs(3600);
        fs::File::options().write(true).open(&path).unwrap().set_modified(an_hour_ago).unwrap();
        assert!(f.clear(&stale, &nothing_local()).unwrap().cleared);
        assert!(f.claim().is_free());
    }

    /// Each time on the share is judged on its own: a claim folder whose time is an hour in the
    /// future (written while a clock was wrong) doesn't hide a record written just now. Before,
    /// the newest time was taken and dropped as a wrong clock, so the recent one went unseen.
    #[test]
    fn a_time_far_in_the_future_never_hides_a_recent_one() {
        let f = fixture();
        let stale = f.stale_session_claim();
        let claim_dir = f.layout.coordination_dir.join("claim");
        written_at_for_tests(&claim_dir, SystemTime::now() + std::time::Duration::from_secs(3600));
        written_at_for_tests(&claim_dir.join(lockwell_core::layout::CLAIM_FILE), SystemTime::now());
        let error = f.clear(&stale, &nothing_local()).unwrap_err();
        assert_eq!(error.code, ErrorCode::ItemBusy, "{error}");
        assert!(error.message.contains("seconds ago"), "{error}");
        assert_eq!(f.claim(), stale, "nothing was cleared");
        // Once the record is old too, the time in the future alone doesn't stop the clear.
        written_an_hour_ago_for_tests(&claim_dir.join(lockwell_core::layout::CLAIM_FILE));
        assert!(f.clear(&stale, &nothing_local()).unwrap().cleared);
        assert!(f.claim().is_free());
    }

    #[test]
    fn a_session_whose_claim_was_cleared_elsewhere_locks_and_leaves_the_new_claim() {
        let f = fixture();
        let session = f.unlock();
        // Another device cleared the claim (the user thought this one was gone) and unlocked.
        let observed = f.claim();
        coordination::clear_stale(&f.layout.coordination_dir, &observed).unwrap();
        let other = coordination::acquire(
            &f.layout.coordination_dir,
            ClaimPurpose::Session,
            ClaimIds { session_id: Some(SessionId::new_random()), operation_id: None },
            Some("Other laptop"),
        )
        .unwrap();
        let theirs = f.claim();
        assert_eq!(session.heartbeat().unwrap_err().code, ErrorCode::RecoveryRequired);
        // Locking here unmounts and leaves the other device's claim alone.
        assert!(matches!(lock(&f.ctx, session), LockResult::Locked { .. }));
        assert_eq!(f.claim(), theirs);
        coordination::release(other).unwrap();
    }

    #[test]
    fn a_claim_that_changed_since_it_was_shown_is_never_cleared() {
        let f = fixture();
        let stale = f.stale_session_claim();
        // Someone clears the stale claim elsewhere and another device unlocks the item.
        coordination::clear_stale(&f.layout.coordination_dir, &stale).unwrap();
        let other = coordination::acquire(
            &f.layout.coordination_dir,
            ClaimPurpose::Session,
            ClaimIds { session_id: Some(SessionId::new_random()), operation_id: None },
            Some("Other laptop"),
        )
        .unwrap();
        let live = f.claim();
        let error = f.clear(&stale, &nothing_local()).unwrap_err();
        assert_eq!(error.code, ErrorCode::ItemBusy, "{error}");
        assert_eq!(f.claim(), live, "the other device's claim is untouched");
        // Shown as free, but held now: also refused.
        let error = f.clear(&ClaimStatus::Free, &nothing_local()).unwrap_err();
        assert_eq!(error.code, ErrorCode::ItemBusy, "{error}");
        assert_eq!(f.claim(), live);
        // The device label is shown to the user.
        let report = inspect_stale_claim(&f.ctx, &f.launcher, &nothing_local()).unwrap();
        assert!(
            matches!(report.claim, ClaimStatus::Held(ref info) if info.device_label.as_deref() == Some("Other laptop"))
        );
        coordination::release(other).unwrap();
    }

    #[test]
    fn a_live_session_on_this_computer_is_refused() {
        let f = fixture();
        let session = f.unlock();
        let held = f.claim();
        let local = LocalUse {
            sessions: vec![LocalSession { package_id: session.package_id, session_id: Some(session.session_id) }],
            unexplained_mounts: Vec::new(),
        };
        let error = inspect_stale_claim(&f.ctx, &f.launcher, &local).unwrap_err();
        assert_eq!(error.code, ErrorCode::ItemBusy, "{error}");
        assert!(error.message.contains("lock"), "{error}");
        let error = f.clear(&held, &local).unwrap_err();
        assert_eq!(error.code, ErrorCode::ItemBusy, "{error}");
        assert_eq!(f.claim(), held, "the live session keeps its claim");
        session.verify_claim().unwrap();
        // An unlock that is still running counts too.
        let opening = LocalUse {
            sessions: vec![LocalSession { package_id: session.package_id, session_id: None }],
            unexplained_mounts: Vec::new(),
        };
        assert_eq!(f.clear(&held, &opening).unwrap_err().code, ErrorCode::ItemBusy);
        assert!(matches!(lock(&f.ctx, session), LockResult::Locked { .. }));
        assert!(f.claim().is_free());
    }

    /// The same item on another computer, or on this one after its journal was lost.
    fn other_computer(f: &Fixture) -> OpContext {
        let root = f.launcher.parent().unwrap().parent().unwrap();
        OpContext {
            engines: Arc::new(SharedMock(f.engine.clone())),
            journal: Journal::open(&root.join("app2").join("journal")).unwrap(),
            platform: Arc::new(FakePlatform::new(&root.join("app2").join("mounts"))),
            faults: Arc::new(NoFaults),
            scan_policy: Default::default(),
            device_label: None,
        }
    }

    fn new_password() -> Secret {
        Secret::from_string("another synthetic password".into())
    }

    /// Stop a password change at `point`, as a power cut would.
    fn cut_off_password_change(f: &mut Fixture, point: &str) {
        let faults = Arc::new(crate::context::ScriptedFaults::new());
        faults.inject(point, crate::context::Fault::Crash);
        f.ctx.faults = faults.clone();
        let request = crate::rewrap::ChangePasswordRequest {
            launcher: f.launcher.clone(),
            old: password(),
            new: new_password(),
            confirmation: new_password(),
            reminder: None,
        };
        crate::rewrap::change_password(&f.ctx, request, &mut NoProgress, &CancelToken::new()).unwrap_err();
        assert!(faults.fired(), "{point}");
        f.ctx.faults = Arc::new(NoFaults);
    }

    fn opens_with(ctx: &OpContext, launcher: &Path, password: Secret) -> LwResult<()> {
        let request = UnlockRequest {
            launcher: launcher.to_path_buf(),
            password,
            mode: AccessMode::ReadWrite,
            open_file_manager: false,
        };
        assert!(matches!(lock(ctx, unlock(ctx, request)?), LockResult::Locked { .. }));
        Ok(())
    }

    /// Audit 2026-12-15, finding 3: an operation whose computer is gone used to block the item
    /// for good. The confirmed clear now removes its marker, and changes nothing else.
    #[test]
    fn an_operation_no_journal_knows_can_be_cleared_with_the_claim() {
        for point in ["changePassword:after-claimed", "changePassword:after-staged", "changePassword:after-committed"] {
            let mut f = fixture();
            cut_off_password_change(&mut f, point);
            // This computer has the record: it has to finish it.
            let error = inspect_stale_claim(&f.ctx, &f.launcher, &nothing_local()).unwrap_err();
            assert_eq!(error.code, ErrorCode::RecoveryRequired, "{point}: {error}");
            assert!(!crate::session::inspect_item(&f.ctx, &f.launcher).unwrap().pending_elsewhere, "{point}");

            let other = other_computer(&f);
            assert!(crate::session::inspect_item(&other, &f.launcher).unwrap().pending_elsewhere, "{point}");
            let report = inspect_stale_claim(&other, &f.launcher, &nothing_local()).unwrap();
            let found = report.abandoned.clone().unwrap_or_else(|| panic!("{point}: the marker is reported"));
            assert_eq!(found.kind, OperationKind::ChangePassword, "{point}");
            let request = |observed: &ClaimStatus, abandoned| ClearClaimRequest { abandoned, ..f.request(observed) };
            // Not without naming it, and not while it may still be running.
            let error = clear_stale_claim(&other, request(&report.claim, None), &nothing_local()).unwrap_err();
            assert_eq!(error.code, ErrorCode::RecoveryRequired, "{point}: {error}");
            let aged = f.age_claim();
            let error =
                clear_stale_claim(&other, request(&aged, Some(found.operation_id)), &nothing_local()).unwrap_err();
            assert_eq!(error.code, ErrorCode::ItemBusy, "{point}: the marker was just written: {error}");
            // The desktop app reads the seconds from these words, to count down to the next try.
            let words = error.message.split_once("written ").and_then(|(_, rest)| rest.split_once(" seconds ago"));
            assert!(words.is_some_and(|(age, _)| age.parse::<u64>().is_ok()), "{error}");
            written_an_hour_ago_for_tests(&f.layout.txn_marker);
            assert!(coordination::read_txn_marker(&f.layout.coordination_dir).unwrap().is_some(), "{point}");

            let cleared =
                clear_stale_claim(&other, request(&aged, Some(found.operation_id)), &nothing_local()).unwrap();
            assert!(cleared.cleared, "{point}");
            let (works, refused) = if point.ends_with("committed") {
                (new_password(), password())
            } else {
                (password(), new_password())
            };
            opens_with(&other, &f.launcher, works).unwrap_or_else(|e| panic!("{point}: {e}"));
            assert!(opens_with(&other, &f.launcher, refused).is_err(), "{point}");

            // The first computer comes back: its record closes, and the item is left alone.
            let pending = crate::list_pending(&f.ctx).unwrap().operations;
            assert_eq!(pending.len(), 1, "{point}");
            let outcome = crate::recover(
                &f.ctx,
                pending[0].operation_id,
                Some(&password()),
                crate::RecoveryDecision::Automatic,
                &mut NoProgress,
                &CancelToken::new(),
            )
            .unwrap_or_else(|e| panic!("{point}: {e}"));
            assert!(outcome.message.contains("cleared on another computer"), "{point}: {}", outcome.message);
            assert!(f.ctx.journal.list().unwrap().is_empty(), "{point}");
        }
    }

    /// A remove protection had moved the package aside for deletion when its computer was lost.
    /// Nothing of it was deleted yet, so the clear puts it back.
    #[test]
    fn a_package_moved_aside_by_a_lost_computer_comes_back() {
        let mut f = fixture();
        let faults = Arc::new(crate::context::ScriptedFaults::new());
        faults.inject("removeProtection:after-deleting", crate::context::Fault::Crash);
        f.ctx.faults = faults.clone();
        let request = crate::restore::RemoveProtectionRequest {
            launcher: f.launcher.clone(),
            password: password(),
            destination_name: None,
            delete_package: true,
            acknowledged_plaintext: true,
            skip_damaged: false,
        };
        crate::restore::remove_protection(&f.ctx, request, &mut NoProgress, &CancelToken::new()).unwrap_err();
        assert!(faults.fired() && !f.layout.package_dir.exists());

        let other = other_computer(&f);
        let error = crate::session::inspect_item(&other, &f.launcher).unwrap_err();
        assert_eq!(error.code, ErrorCode::RecoveryRequired, "{error}");
        assert!(error.message.contains("recover-claim"), "{error}");
        let report = inspect_stale_claim(&other, &f.launcher, &nothing_local()).unwrap();
        let operation = report.abandoned.as_ref().unwrap().operation_id;
        let aside = f.layout.data_root.join(format!(".deleting-{operation}"));
        let coordination_dir = aside.join(lockwell_core::layout::COORDINATION_DIR);
        age_claim_for_tests(&coordination_dir);
        written_an_hour_ago_for_tests(&coordination_dir.join(lockwell_core::layout::TXN_MARKER_FILE));
        let observed = coordination::inspect(&coordination_dir).unwrap();
        let request = ClearClaimRequest { abandoned: Some(operation), ..f.request(&observed) };
        assert!(clear_stale_claim(&other, request, &nothing_local()).unwrap().cleared);
        assert!(!aside.exists() && f.claim().is_free());
        opens_with(&other, &f.launcher, password()).unwrap();
        // What was restored before is still there.
        assert!(f.launcher.with_extension("").join("a.txt").exists());
    }

    /// Only for the words the user reads: this computer's own claim, left by a crash.
    #[test]
    fn a_claim_of_this_computer_is_recognised_by_its_label() {
        let mut f = fixture();
        f.ctx.device_label = Some("Laptop".into());
        drop(f.unlock());
        assert!(crate::session::inspect_item(&f.ctx, &f.launcher).unwrap().claim_is_ours);
        f.ctx.device_label = Some("Desktop".into());
        assert!(!crate::session::inspect_item(&f.ctx, &f.launcher).unwrap().claim_is_ours);
        f.ctx.device_label = None;
        assert!(!crate::session::inspect_item(&f.ctx, &f.launcher).unwrap().claim_is_ours);
    }

    /// The original a protect had set aside is named, so nobody deletes it too early.
    #[test]
    fn what_a_lost_protect_left_is_named() {
        let f = fixture();
        let operation = OperationId::new_random();
        let marker = TxnMarker::new(operation, OperationKind::Protect, "published", Some(f.package_id)).unwrap();
        coordination::write_txn_marker(&f.layout.coordination_dir, &marker).unwrap();
        let left = f.layout.parent.join(lockwell_core::layout::retired_name("Stale data", operation));
        fs::create_dir(&left).unwrap();
        fs::create_dir(f.layout.parent.join("Stale data.lockwell-retired-of another one")).unwrap();
        let report = inspect_stale_claim(&f.ctx, &f.launcher, &nothing_local()).unwrap();
        assert_eq!(report.leftovers, [left]);
        assert_eq!(report.abandoned.unwrap().operation_id, operation);
    }

    #[test]
    fn an_unfinished_operation_in_this_computers_journal_is_refused() {
        let f = fixture();
        let stale = f.stale_session_claim();
        let mut record =
            JournalRecord::new(OperationId::new_random(), OperationKind::ChangePassword, "validated", &f.layout.parent)
                .unwrap();
        record.package_id = Some(f.package_id);
        f.ctx.journal.begin(&record).unwrap();
        let error = f.clear(&stale, &nothing_local()).unwrap_err();
        assert_eq!(error.code, ErrorCode::RecoveryRequired, "{error}");
        assert!(error.message.contains(&record.operation_id.to_string()), "{error}");
        assert_eq!(f.claim(), stale);
        // A record of another item doesn't matter.
        f.ctx.journal.complete(record.operation_id).unwrap();
        let mut other =
            JournalRecord::new(OperationId::new_random(), OperationKind::Protect, "copying", &f.layout.parent).unwrap();
        other.package_id = Some(PackageId::new_random());
        f.ctx.journal.begin(&other).unwrap();
        assert!(f.clear(&stale, &nothing_local()).unwrap().cleared);
    }

    #[test]
    fn a_lockwell_drive_this_computer_cant_account_for_is_refused() {
        let f = fixture();
        let stale = f.stale_session_claim();
        let drive = if cfg!(windows) {
            PathBuf::from(r"W:\")
        } else {
            PathBuf::from("/run/lockwell/mounts/x")
        };
        let local = LocalUse { sessions: Vec::new(), unexplained_mounts: vec![drive.clone()] };
        let error = inspect_stale_claim(&f.ctx, &f.launcher, &local).unwrap_err();
        assert_eq!(error.code, ErrorCode::ItemBusy, "{error}");
        assert!(error.message.contains(&drive.display().to_string()), "{error}");
        let error = f.clear(&stale, &local).unwrap_err();
        assert_eq!(error.code, ErrorCode::ItemBusy, "{error}");
        assert_eq!(f.claim(), stale);
        // Once the drive is gone, the claim can be cleared.
        assert!(f.clear(&stale, &nothing_local()).unwrap().cleared);
    }

    #[test]
    fn a_free_item_has_nothing_to_clear() {
        let f = fixture();
        let report = inspect_stale_claim(&f.ctx, &f.launcher, &nothing_local()).unwrap();
        assert!(report.claim.is_free());
        // A Lockwell drive elsewhere doesn't matter when there's nothing to clear.
        let local = LocalUse { sessions: Vec::new(), unexplained_mounts: vec![PathBuf::from("W:\\")] };
        assert!(inspect_stale_claim(&f.ctx, &f.launcher, &local).unwrap().claim.is_free());
        let cleared = f.clear(&ClaimStatus::Free, &nothing_local()).unwrap();
        assert!(!cleared.cleared);
    }

    #[test]
    fn incomplete_and_unreadable_claims_can_be_cleared() {
        let f = fixture();
        let claim_dir = f.layout.coordination_dir.join("claim");
        fs::create_dir_all(&claim_dir).unwrap();
        let report = inspect_stale_claim(&f.ctx, &f.launcher, &nothing_local()).unwrap();
        assert_eq!(report.claim, ClaimStatus::Incomplete);
        f.age_claim();
        assert!(f.clear(&report.claim, &nothing_local()).unwrap().cleared);
        assert!(f.claim().is_free());

        fs::create_dir_all(&claim_dir).unwrap();
        fs::write(claim_dir.join("claim.json"), b"{ not a claim").unwrap();
        f.age_claim();
        let report = inspect_stale_claim(&f.ctx, &f.launcher, &nothing_local()).unwrap();
        assert!(matches!(report.claim, ClaimStatus::Unreadable(_)), "{:?}", report.claim);
        // The content changed after it was shown: refused.
        fs::write(claim_dir.join("claim.json"), b"{ another broken claim").unwrap();
        f.age_claim();
        assert_eq!(f.clear(&report.claim, &nothing_local()).unwrap_err().code, ErrorCode::ItemBusy);
        let report = inspect_stale_claim(&f.ctx, &f.launcher, &nothing_local()).unwrap();
        assert!(f.clear(&report.claim, &nothing_local()).unwrap().cleared);
        assert!(f.claim().is_free());
    }

    /// A claim written in the last 3 minutes is never cleared, whatever its state: a live
    /// unlock on another device before its first heartbeat, a claim that's still being taken
    /// (no record yet), and one whose record can't be read (a newer Lockwell's). A heartbeat
    /// that can't be read at all means try again. Unlocking writes the first heartbeat at once.
    #[test]
    fn a_claim_written_recently_is_never_cleared_whatever_its_state() {
        let f = fixture();
        let session = f.unlock();
        let beat = coordination::read_heartbeat(&f.layout.coordination_dir).unwrap();
        assert!(beat.is_some(), "unlock writes the first heartbeat");
        assert!(matches!(lock(&f.ctx, session), LockResult::Locked { .. }));

        let claim_dir = f.layout.coordination_dir.join("claim");
        let newer = br#"{"schemaVersion":2,"token":"x","purpose":"session"}"#;
        for state in ["held without a heartbeat", "incomplete", "from a newer Lockwell"] {
            match state {
                "held without a heartbeat" => {
                    // Another device has just taken the claim to unlock the item.
                    let held = coordination::acquire(
                        &f.layout.coordination_dir,
                        ClaimPurpose::Session,
                        ClaimIds { session_id: Some(SessionId::new_random()), operation_id: None },
                        Some("Other laptop"),
                    )
                    .unwrap();
                    drop(held);
                }
                "incomplete" => fs::create_dir(&claim_dir).unwrap(),
                _ => {
                    fs::create_dir(&claim_dir).unwrap();
                    fs::write(claim_dir.join("claim.json"), newer).unwrap();
                }
            }
            let shown = inspect_stale_claim(&f.ctx, &f.launcher, &nothing_local()).unwrap().claim;
            let error = f.clear(&shown, &nothing_local()).unwrap_err();
            assert_eq!(error.code, ErrorCode::ItemBusy, "{state}: {error}");
            assert!(error.message.contains("seconds ago"), "{state}: {error}");
            assert_eq!(f.claim(), shown, "{state}: nothing was cleared");
            let shown = f.age_claim();
            assert!(f.clear(&shown, &nothing_local()).unwrap().cleared, "{state}: cleared once it's old");
        }

        // An old claim whose heartbeat can't be read: try again, nothing is cleared.
        f.stale_session_claim();
        let beat = claim_dir.join(coordination::HEARTBEAT_FILE);
        if beat.exists() {
            fs::remove_file(&beat).unwrap();
        }
        fs::create_dir(&beat).unwrap();
        let stale = f.age_claim();
        let error = f.clear(&stale, &nothing_local()).unwrap_err();
        assert_eq!(error.code, ErrorCode::ItemBusy, "{error}");
        assert!(error.message.contains("Try again"), "{error}");
        assert_eq!(f.claim(), stale);
    }

    mod protect_claims {
        use super::*;
        use crate::crash_matrix::backdate;

        /// A folder of a protected item (the fixture's share), and its protect claim folder.
        fn folder(f: &Fixture) -> (PathBuf, PathBuf) {
            let folder = f.layout.parent.clone();
            let claim = folder.join(".lockwell-data").join(".conversion").join("claim");
            (folder, claim)
        }

        fn clear(f: &Fixture, folder: &Path, observed: &ClaimStatus) -> LwResult<ClearedConversionClaim> {
            let request = ClearConversionClaimRequest {
                folder: folder.to_path_buf(),
                observed: observed.clone(),
                confirmed: true,
            };
            clear_stale_conversion_claim(&f.ctx, request)
        }

        fn backdate_claim(claim: &Path) {
            for path in [claim.join("claim.json"), claim.join(coordination::HEARTBEAT_FILE), claim.to_path_buf()] {
                if path.exists() {
                    backdate(&path);
                }
            }
        }

        /// A protect that stopped while it took its claim left it without a record. The guided
        /// clear removes it once it's old, after the confirmation, and protect runs again.
        #[test]
        fn a_broken_protect_claim_is_cleared_only_when_nothing_uses_it() {
            let f = fixture();
            let (folder, claim) = folder(&f);
            fs::create_dir_all(&claim).unwrap();
            let report = inspect_conversion_claim(&f.ctx, &folder).unwrap();
            assert_eq!(report.claim, ClaimStatus::Incomplete);
            assert_eq!(report.folder, folder);

            // Without the confirmation nothing is cleared.
            let unconfirmed = ClearConversionClaimRequest {
                folder: folder.clone(),
                observed: report.claim.clone(),
                confirmed: false,
            };
            let error = clear_stale_conversion_claim(&f.ctx, unconfirmed).unwrap_err();
            assert_eq!(error.code, ErrorCode::InvalidSelection, "{error}");
            // Just written: a protect may be starting on another device right now.
            let error = clear(&f, &folder, &report.claim).unwrap_err();
            assert_eq!(error.code, ErrorCode::ItemBusy, "{error}");
            assert!(error.message.contains("seconds ago"), "{error}");
            assert!(claim.is_dir());
            backdate_claim(&claim);

            // An unfinished protect in this folder on this computer: its recovery comes first.
            let mut record =
                JournalRecord::new(OperationId::new_random(), OperationKind::Protect, "validated", &folder).unwrap();
            record.package_id = Some(PackageId::new_random());
            f.ctx.journal.begin(&record).unwrap();
            for error in
                [inspect_conversion_claim(&f.ctx, &folder).unwrap_err(), clear(&f, &folder, &report.claim).unwrap_err()]
            {
                assert_eq!(error.code, ErrorCode::RecoveryRequired, "{error}");
                assert!(error.message.contains(&record.operation_id.to_string()), "{error}");
            }
            f.ctx.journal.complete(record.operation_id).unwrap();

            // A protect, a recovery or another change running on this computer right now.
            let running = f.ctx.journal.lock_conversion().unwrap();
            assert_eq!(clear(&f, &folder, &report.claim).unwrap_err().code, ErrorCode::ItemBusy);
            drop(running);
            assert!(claim.is_dir(), "nothing was cleared");

            let cleared = clear(&f, &folder, &report.claim).unwrap();
            assert!(cleared.cleared);
            assert_eq!(cleared.report.claim, ClaimStatus::Incomplete, "the report shows what was cleared");
            assert!(!claim.exists());
            let left: Vec<_> = fs::read_dir(claim.parent().unwrap()).unwrap().collect();
            assert!(left.is_empty(), "no clock probe or tombstone is left: {left:?}");
            assert!(!clear(&f, &folder, &report.claim).unwrap().cleared, "already gone");
            assert!(inspect_conversion_claim(&f.ctx, &folder).unwrap().claim.is_free());
        }

        /// A readable claim: refused while its operation is in this computer's journal, while
        /// it's recent by the share's clock or by the time in it, and when it changed since it
        /// was shown. Cleared once it's old.
        #[test]
        fn a_readable_protect_claim_follows_the_same_rules_as_item_claims() {
            let f = fixture();
            let (folder, claim) = folder(&f);
            let op = OperationId::new_random();
            let ids = ClaimIds { operation_id: Some(op), session_id: None };
            let held =
                coordination::acquire(claim.parent().unwrap(), ClaimPurpose::Conversion, ids, Some("Laptop")).unwrap();
            // Its operation is unfinished on this computer, in whatever folder it recorded.
            let elsewhere = folder.parent().unwrap().to_path_buf();
            let record = JournalRecord::new(op, OperationKind::Protect, "copying", &elsewhere).unwrap();
            f.ctx.journal.begin(&record).unwrap();
            let error = inspect_conversion_claim(&f.ctx, &folder).unwrap_err();
            assert_eq!(error.code, ErrorCode::RecoveryRequired, "{error}");
            f.ctx.journal.complete(op).unwrap();

            // Taken just now, by the share's clock and by its own time.
            let shown = inspect_conversion_claim(&f.ctx, &folder).unwrap().claim;
            assert!(matches!(shown, ClaimStatus::Held(ref info) if info.operation_id == Some(op)));
            assert_eq!(clear(&f, &folder, &shown).unwrap_err().code, ErrorCode::ItemBusy);
            // Old on the share, but the time in the record is recent: still refused.
            backdate_claim(&claim);
            assert_eq!(clear(&f, &folder, &shown).unwrap_err().code, ErrorCode::ItemBusy);
            drop(held);

            // A claim another device left an hour ago.
            let mut info = match shown {
                ClaimStatus::Held(info) => info,
                other => panic!("{other:?}"),
            };
            info.created_at_unix -= 3600;
            fs::write(claim.join("claim.json"), info.to_json().unwrap()).unwrap();
            backdate_claim(&claim);
            let stale = inspect_conversion_claim(&f.ctx, &folder).unwrap().claim;
            // Changed after it was shown: refused.
            assert_eq!(clear(&f, &folder, &ClaimStatus::Incomplete).unwrap_err().code, ErrorCode::ItemBusy);
            assert!(clear(&f, &folder, &stale).unwrap().cleared);
            assert!(!claim.exists());

            // Damaged content is cleared the same way.
            fs::create_dir_all(&claim).unwrap();
            fs::write(claim.join("claim.json"), b"{ not a claim").unwrap();
            backdate_claim(&claim);
            let broken = inspect_conversion_claim(&f.ctx, &folder).unwrap().claim;
            assert!(matches!(broken, ClaimStatus::Unreadable(_)), "{broken:?}");
            assert!(clear(&f, &folder, &broken).unwrap().cleared);

            // A folder without Lockwell data has nothing to clear.
            let empty = folder.join("Plain folder");
            fs::create_dir(&empty).unwrap();
            assert!(inspect_conversion_claim(&f.ctx, &empty).unwrap().claim.is_free());
            assert!(!clear(&f, &empty, &ClaimStatus::Free).unwrap().cleared);
            assert_eq!(
                inspect_conversion_claim(&f.ctx, Path::new("relative")).unwrap_err().code,
                ErrorCode::InvalidSelection
            );
        }
    }
}
