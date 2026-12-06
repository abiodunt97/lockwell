//! Crash and failure matrix (plan sections 6.1, 6.2 "Cancellation", 14.2 "Failures", AC-08
//! to AC-11).
//!
//! Each workflow runs once without faults to record every fault point it reaches, in order.
//! Then, for every point, a fresh temp folder runs the workflow again with
//! [`Fault::Crash`] at that point, and once more with
//! `Fault::Fail(ErrorCode::NetworkUnavailable)`.
//!
//! After the interruption, before any recovery, the no-loss invariant must hold:
//!
//! * Protect: the original tree is complete in the source folder or in the retired sibling,
//!   or the launcher resolves to a package whose vault holds the complete original tree.
//! * Change password: the live vault opens with the old or the new password and holds the
//!   complete original tree.
//! * Remove protection, package kept: the launcher resolves to a package whose vault opens
//!   with the password and holds the complete original tree (the package is never touched).
//! * Remove protection, package deleted: that, or the quarantined package (tombstone) holds
//!   the complete tree, or the restored folder holds the complete tree.
//!
//! In every case the neighbouring folder is byte for byte unchanged.
//!
//! Protected files (plan section 10) run the same matrix. A file's "tree" is the file under
//! the key `content` plus, for a restore, the other files its vault holds next to it under
//! `extra/...`: the restore fixture saves an edited file, an editor's lock file and a
//! subfolder through the vault first, so every point of the 2-step publish (the file, then
//! its extra-files folder) is interrupted too.
//!
//! An injected `Fail` must never turn into success. If the workflow reports the injected
//! `NETWORK_UNAVAILABLE` itself, it must have undone everything (journal empty, start state
//! back). Otherwise it reports `RECOVERY_REQUIRED`, `WRITE_OUTCOME_UNKNOWN` or
//! `PLAINTEXT_CLEANUP_INCOMPLETE`.
//!
//! Then recovery runs as a user would run it: Automatic with the password, the password
//! change command with both passwords when the generic recovery asks for them, and
//! RollForward (the CLI's `--finish`) when an interrupted package deletion asks for it.
//! The end state must be consistent: fully done or fully undone, journal empty, no claim,
//! no marker, no staging, retired, restoring, tombstone or temp entries, and nothing else
//! in the parent folder.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use lockwell_core::layout::{RESERVED_DATA_DIR, RESTORING_INFIX, RETIRED_INFIX, TEMP_INFIX};
use lockwell_core::{CancelToken, ErrorCode, ItemKind, LwError, LwResult, NoProgress, OperationKind, Secret};
use lockwell_engine_api::{ITEM_METADATA_PATH, MockEngine, TreeEntryKind, VaultEngine};
use sha2::{Digest, Sha256};

use crate::context::{EngineFactory, FakePlatform, Fault, OpContext, ScriptedFaults, is_injected_crash};
use crate::item_meta::FileItem;
use crate::journal::Journal;
use crate::protect::{OriginalPolicy, ProtectFileRequest, ProtectRequest, protect_file, protect_folder, read_vault};
use crate::recovery::RecoveryDecision;
use crate::restore::{RemoveProtectionRequest, remove_protection};
use crate::rewrap::{ChangePasswordRequest, change_password, recover_password_change};

const SOURCE: &str = "Fixture data";
const LAUNCHER: &str = "Fixture data.lwfolder";
const NEIGHBOUR: &str = "Neighbour";
const RESTORED: &str = "Restored folder";
const SOURCE_FILE: &str = "Passport.pdf";
const LAUNCHER_FILE: &str = "Passport.pdf.lwfile";
const RESTORED_FILE: &str = "Restored passport.pdf";
const EXTRA_FILES: &str = "Restored passport.pdf.lockwell-extra-files";
const PASSPORT: &[u8] = b"synthetic passport bytes";
const EDITED: &[u8] = b"edited through the mount";

struct MockFactory;

impl EngineFactory for MockFactory {
    fn spawn(&self) -> LwResult<Box<dyn VaultEngine>> {
        Ok(Box::new(MockEngine::new()))
    }
}

fn old_password() -> Secret {
    Secret::from_string("test-only folder password".into())
}

fn new_password() -> Secret {
    Secret::from_string("test-only replacement password".into())
}

/// `None` for a directory, the SHA-256 of the content for a file.
type Tree = BTreeMap<String, Option<[u8; 32]>>;

fn original_tree() -> Tree {
    let mut tree = Tree::new();
    tree.insert("nested".into(), None);
    tree.insert("nested/content.txt".into(), Some(Sha256::digest(b"synthetic sample bytes").into()));
    tree.insert("nested/empty".into(), None);
    tree.insert("zero.txt".into(), Some(Sha256::digest(b"").into()));
    tree
}

/// A protected file as the fixture makes it: the file (protect), or the edited file plus the
/// other files saved next to it (restore).
fn original_file(workflow: Workflow) -> Tree {
    let mut tree = Tree::new();
    if workflow.is_protect() {
        tree.insert("content".into(), Some(Sha256::digest(PASSPORT).into()));
        return tree;
    }
    tree.insert("content".into(), Some(Sha256::digest(EDITED).into()));
    tree.insert("extra".into(), None);
    tree.insert("extra/~$Passport.pdf".into(), Some(Sha256::digest(b"lock file").into()));
    tree.insert("extra/Old versions".into(), None);
    tree.insert("extra/Old versions/v1.pdf".into(), Some(Sha256::digest(b"first version").into()));
    tree
}

/// The plaintext of a restored or original file: the file at `file` (key `content`) and the
/// folder `extras` if it exists (keys `extra/...`). `None` if `file` isn't a regular file.
fn file_cleartext(file: &Path, extras: Option<&Path>) -> Option<Tree> {
    if !fs::symlink_metadata(file).is_ok_and(|m| m.is_file()) {
        return None;
    }
    let mut tree = Tree::new();
    tree.insert("content".into(), Some(Sha256::digest(fs::read(file).unwrap()).into()));
    if let Some(found) = extras.and_then(plain_tree) {
        tree.insert("extra".into(), None);
        tree.extend(found.into_iter().map(|(key, value)| (format!("extra/{key}"), value)));
    }
    Some(tree)
}

/// A protected file's vault in the same form: its file (named by the metadata) and every
/// other item in `content/`.
fn file_vault(vault_dir: &Path, password: &Secret) -> Option<Tree> {
    let mut engine = MockEngine::new();
    let handle = engine.authenticate(vault_dir, password).ok()?;
    let item = engine.read_metadata(&handle, ITEM_METADATA_PATH).ok()?.and_then(|json| FileItem::parse(&json).ok());
    let mut entries = Vec::new();
    let listed = engine.list_tree(&handle, true, &mut |e| entries.push(e), &mut NoProgress, &CancelToken::new());
    engine.close(handle).ok()?;
    let primary = item?.content_path();
    listed.ok()?;
    let mut tree = Tree::new();
    for entry in entries {
        let value = if entry.kind == TreeEntryKind::Dir {
            None
        } else {
            entry.sha256
        };
        if entry.path == primary {
            tree.insert("content".into(), value);
        } else if let Some(rel) = entry.path.strip_prefix("content/") {
            tree.insert("extra".into(), None);
            tree.insert(format!("extra/{rel}"), value);
        }
    }
    Some(tree)
}

fn neighbour_tree() -> Tree {
    let mut tree = Tree::new();
    tree.insert("keep.txt".into(), Some(Sha256::digest(b"unrelated sample bytes").into()));
    tree
}

/// The plaintext tree under `root`, or `None` if `root` isn't a directory.
fn plain_tree(root: &Path) -> Option<Tree> {
    fn walk(dir: &Path, prefix: &str, out: &mut Tree) {
        for entry in fs::read_dir(dir).unwrap() {
            let entry = entry.unwrap();
            let name = entry.file_name().into_string().unwrap();
            let rel = if prefix.is_empty() {
                name
            } else {
                format!("{prefix}/{name}")
            };
            let kind = entry.file_type().unwrap();
            assert!(!kind.is_symlink(), "unexpected link {rel}");
            if kind.is_dir() {
                out.insert(rel.clone(), None);
                walk(&entry.path(), &rel, out);
            } else {
                out.insert(rel, Some(Sha256::digest(fs::read(entry.path()).unwrap()).into()));
            }
        }
    }
    if !fs::symlink_metadata(root).is_ok_and(|m| m.is_dir()) {
        return None;
    }
    let mut out = Tree::new();
    walk(root, "", &mut out);
    Some(out)
}

/// The decrypted tree of the vault in `vault_dir` if `password` opens it.
fn vault_tree(vault_dir: &Path, password: &Secret) -> Option<Tree> {
    let id = lockwell_engine_api::MockEngine::new().authenticate(vault_dir, password).ok()?.engine_vault_id();
    let mut engine = MockEngine::new();
    let entries = read_vault(&mut engine, vault_dir, password, id, &mut NoProgress, &CancelToken::new()).ok()?;
    Some(
        entries
            .into_iter()
            .map(|e| {
                (
                    e.path,
                    if e.kind == TreeEntryKind::Dir {
                        None
                    } else {
                        e.sha256
                    },
                )
            })
            .collect(),
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Workflow {
    ProtectDelete,
    ProtectKeep,
    ChangePassword,
    RestoreKeepPackage,
    RestoreDeletePackage,
    ProtectFileDelete,
    ProtectFileKeep,
    RestoreFileKeepPackage,
    RestoreFileDeletePackage,
}

impl Workflow {
    fn is_protect(self) -> bool {
        matches!(
            self,
            Workflow::ProtectDelete | Workflow::ProtectKeep | Workflow::ProtectFileDelete | Workflow::ProtectFileKeep
        )
    }

    fn kind(self) -> ItemKind {
        match self {
            Workflow::ProtectFileDelete
            | Workflow::ProtectFileKeep
            | Workflow::RestoreFileKeepPackage
            | Workflow::RestoreFileDeletePackage => ItemKind::File,
            _ => ItemKind::Directory,
        }
    }

    fn keeps_original(self) -> bool {
        matches!(self, Workflow::ProtectKeep | Workflow::ProtectFileKeep)
    }

    fn deletes_package(self) -> bool {
        matches!(self, Workflow::RestoreDeletePackage | Workflow::RestoreFileDeletePackage)
    }

    fn is_restore(self) -> bool {
        matches!(
            self,
            Workflow::RestoreKeepPackage
                | Workflow::RestoreDeletePackage
                | Workflow::RestoreFileKeepPackage
                | Workflow::RestoreFileDeletePackage
        )
    }
}

/// How a consistent end state looks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EndState {
    /// Nothing changed (protect rolled back, password unchanged, restore rolled back).
    Undone,
    /// The workflow completed.
    Done,
    /// A restore asked to delete the package finished but kept it, the safe default that
    /// Automatic recovery chooses.
    PackageKept,
}

struct Fixture {
    _tmp: tempfile::TempDir,
    share: PathBuf,
    ctx: OpContext,
    faults: Arc<ScriptedFaults>,
    kind: ItemKind,
}

impl Fixture {
    fn new(workflow: Workflow) -> Self {
        let tmp = tempfile::tempdir().unwrap();
        #[cfg(unix)]
        let root = fs::canonicalize(tmp.path()).unwrap();
        #[cfg(not(unix))]
        let root = lockwell_platform::long_selection_path(tmp.path()).unwrap();
        let share = root.join("share");
        let kind = workflow.kind();
        fs::create_dir_all(&share).unwrap();
        if kind == ItemKind::Directory {
            let source = share.join(SOURCE);
            fs::create_dir_all(source.join("nested/empty")).unwrap();
            fs::write(source.join("nested/content.txt"), b"synthetic sample bytes").unwrap();
            fs::write(source.join("zero.txt"), []).unwrap();
        } else {
            fs::write(share.join(SOURCE_FILE), PASSPORT).unwrap();
        }
        fs::create_dir_all(share.join(NEIGHBOUR)).unwrap();
        fs::write(share.join(NEIGHBOUR).join("keep.txt"), b"unrelated sample bytes").unwrap();
        let faults = Arc::new(ScriptedFaults::new());
        let ctx = OpContext {
            engines: Arc::new(MockFactory),
            journal: Journal::open(&root.join("app").join("journal")).unwrap(),
            platform: Arc::new(FakePlatform::new(&root.join("app").join("mounts"))),
            faults: faults.clone(),
            scan_policy: Default::default(),
            device_label: None,
        };
        Fixture { _tmp: tmp, share, ctx, faults, kind }
    }

    fn source(&self) -> PathBuf {
        self.share.join(self.source_name())
    }

    fn source_name(&self) -> &'static str {
        match self.kind {
            ItemKind::Directory => SOURCE,
            ItemKind::File => SOURCE_FILE,
        }
    }

    fn launcher_name(&self) -> &'static str {
        match self.kind {
            ItemKind::Directory => LAUNCHER,
            ItemKind::File => LAUNCHER_FILE,
        }
    }

    fn launcher(&self) -> PathBuf {
        self.share.join(self.launcher_name())
    }

    /// The original as the fixture made it, in the form [`Fixture::cleartext`] and
    /// [`Fixture::vault_content`] report.
    fn original(&self, workflow: Workflow) -> Option<Tree> {
        Some(match self.kind {
            ItemKind::Directory => original_tree(),
            ItemKind::File => original_file(workflow),
        })
    }

    /// The plaintext original at `path` (a folder, or a file without extra files).
    fn cleartext(&self, path: &Path) -> Option<Tree> {
        match self.kind {
            ItemKind::Directory => plain_tree(path),
            ItemKind::File => file_cleartext(path, None),
        }
    }

    /// The restored plaintext: the folder, or the file with its extra-files folder.
    fn restored(&self) -> Option<Tree> {
        match self.kind {
            ItemKind::Directory => plain_tree(&self.share.join(RESTORED)),
            ItemKind::File => file_cleartext(&self.share.join(RESTORED_FILE), Some(&self.share.join(EXTRA_FILES))),
        }
    }

    fn restored_names(&self) -> Vec<&'static str> {
        match self.kind {
            ItemKind::Directory => vec![RESTORED],
            ItemKind::File => vec![RESTORED_FILE, EXTRA_FILES],
        }
    }

    fn vault_content(&self, vault_dir: &Path, password: &Secret) -> Option<Tree> {
        match self.kind {
            ItemKind::Directory => vault_tree(vault_dir, password),
            ItemKind::File => file_vault(vault_dir, password),
        }
    }

    fn data_root(&self) -> PathBuf {
        self.share.join(RESERVED_DATA_DIR)
    }

    fn protect(&self, original: OriginalPolicy) -> LwResult<()> {
        match self.kind {
            ItemKind::Directory => protect_folder(
                &self.ctx,
                ProtectRequest {
                    source: self.source(),
                    password: old_password(),
                    confirmation: old_password(),
                    original,
                    display_stem: None,
                    acknowledged_quiescence: true,
                    // Every interruption point runs with a reminder in the package too.
                    reminder: Some("synthetic reminder".into()),
                },
                &mut NoProgress,
                &CancelToken::new(),
            )
            .map(|_| ()),
            ItemKind::File => protect_file(
                &self.ctx,
                ProtectFileRequest {
                    source: self.source(),
                    password: old_password(),
                    confirmation: old_password(),
                    original,
                    display_stem: None,
                    acknowledged_quiescence: true,
                    reminder: Some("synthetic reminder".into()),
                },
                &mut NoProgress,
                &CancelToken::new(),
            )
            .map(|_| ()),
        }
    }

    /// Prepare the starting state of `workflow` (a protected item for everything but
    /// protect) without any fault. A protected file also gets an editor's save, its lock file
    /// and a subfolder of old versions, as programs leave them through the mount.
    fn setup(&self, workflow: Workflow) {
        if !workflow.is_protect() {
            self.protect(OriginalPolicy::Delete).unwrap();
        }
        if workflow.is_restore() && self.kind == ItemKind::File {
            let vault = self.package_vault().unwrap();
            let mut engine = MockEngine::new();
            let handle = engine.authenticate(&vault, &old_password()).unwrap();
            engine.write_vault_file(&handle, "content/Passport.pdf", EDITED).unwrap();
            engine.write_vault_file(&handle, "content/~$Passport.pdf", b"lock file").unwrap();
            engine.write_vault_file(&handle, "content/Old versions/v1.pdf", b"first version").unwrap();
            engine.close(handle).unwrap();
        }
    }

    fn run(&self, workflow: Workflow) -> LwResult<()> {
        match workflow {
            Workflow::ProtectDelete | Workflow::ProtectFileDelete => self.protect(OriginalPolicy::Delete),
            Workflow::ProtectKeep | Workflow::ProtectFileKeep => self.protect(OriginalPolicy::Keep),
            Workflow::ChangePassword => change_password(
                &self.ctx,
                ChangePasswordRequest {
                    launcher: self.launcher(),
                    old: old_password(),
                    new: new_password(),
                    confirmation: new_password(),
                    reminder: None,
                },
                &mut NoProgress,
                &CancelToken::new(),
            )
            .map(|_| ()),
            _ => remove_protection(
                &self.ctx,
                RemoveProtectionRequest {
                    launcher: self.launcher(),
                    password: old_password(),
                    destination_name: Some(self.restored_names()[0].into()),
                    delete_package: workflow.deletes_package(),
                    acknowledged_plaintext: true,
                },
                &mut NoProgress,
                &CancelToken::new(),
            )
            .map(|_| ()),
        }
    }

    /// Every vault directory under the data root, with the folder that holds it.
    fn vault_dirs(&self) -> Vec<PathBuf> {
        let Ok(entries) = fs::read_dir(self.data_root()) else {
            return Vec::new();
        };
        entries.map(|e| e.unwrap().path().join("vault")).filter(|v| v.join("vault.cryptomator").is_file()).collect()
    }

    fn package_vault(&self) -> Option<PathBuf> {
        lockwell_descriptor::load(&self.launcher()).ok().map(|item| item.layout.vault_dir)
    }

    fn retired_dirs(&self) -> Vec<PathBuf> {
        fs::read_dir(&self.share)
            .unwrap()
            .map(|e| e.unwrap().path())
            .filter(|p| p.file_name().unwrap().to_str().unwrap().contains(RETIRED_INFIX))
            .collect()
    }

    /// The no-loss invariant for `workflow` (see the module documentation).
    fn assert_no_loss(&self, workflow: Workflow, label: &str) {
        let original = self.original(workflow);
        assert_eq!(plain_tree(&self.share.join(NEIGHBOUR)), Some(neighbour_tree()), "{label}: neighbour changed");
        let package_complete =
            |password: &Secret| self.package_vault().is_some_and(|v| self.vault_content(&v, password) == original);
        let ok = if workflow.is_protect() {
            self.cleartext(&self.source()) == original
                || self.retired_dirs().iter().any(|r| self.cleartext(r) == original)
                || package_complete(&old_password())
        } else if workflow == Workflow::ChangePassword {
            package_complete(&old_password()) || package_complete(&new_password())
        } else if !workflow.deletes_package() {
            package_complete(&old_password())
        } else {
            self.vault_dirs().iter().any(|v| self.vault_content(v, &old_password()) == original)
                || self.restored() == original
        };
        assert!(ok, "{label}: no complete copy of the original tree is left");
    }

    /// Recover every pending operation the way a user would.
    fn recover_all(&self, label: &str) {
        let report = crate::list_pending(&self.ctx).unwrap_or_else(|e| panic!("{label}: listing pending: {e}"));
        assert!(report.unreadable.is_empty(), "{label}: unreadable journal records {:?}", report.unreadable);
        let pending = report.operations;
        assert!(pending.len() <= 1, "{label}: more than one pending operation");
        for op in pending {
            let run = |decision| {
                crate::recover(
                    &self.ctx,
                    op.operation_id,
                    Some(&old_password()),
                    decision,
                    &mut NoProgress,
                    &CancelToken::new(),
                )
            };
            let mut result = run(RecoveryDecision::Automatic);
            if let Err(e) = &result
                && e.code == ErrorCode::RecoveryRequired
            {
                result = match op.kind {
                    OperationKind::ChangePassword => recover_password_change(
                        &self.ctx,
                        op.operation_id,
                        &old_password(),
                        &new_password(),
                        &mut NoProgress,
                        &CancelToken::new(),
                    ),
                    OperationKind::RemoveProtection => run(RecoveryDecision::RollForward),
                    _ => result,
                };
            }
            result.unwrap_or_else(|e| panic!("{label}: recovery of {} at {} failed: {e}", op.kind.as_str(), op.phase));
        }
        assert!(self.ctx.journal.list().unwrap().is_empty(), "{label}: journal not empty after recovery");
    }

    /// Names in the parent folder, sorted.
    fn share_names(&self) -> Vec<String> {
        let mut names: Vec<String> =
            fs::read_dir(&self.share).unwrap().map(|e| e.unwrap().file_name().into_string().unwrap()).collect();
        names.sort();
        names
    }

    /// No claim, marker, staging, tombstone or temp entry anywhere in the data root. Returns
    /// the package folders found.
    fn assert_data_root_clean(&self, label: &str) -> Vec<PathBuf> {
        let mut packages = Vec::new();
        let Ok(entries) = fs::read_dir(self.data_root()) else {
            return packages;
        };
        for entry in entries {
            let entry = entry.unwrap();
            let name = entry.file_name().into_string().unwrap();
            let path = entry.path();
            if name == ".conversion" {
                assert!(
                    fs::read_dir(&path).unwrap().next().is_none(),
                    "{label}: conversion coordination folder isn't empty"
                );
                continue;
            }
            assert!(lockwell_core::PackageId::parse(&name).is_ok(), "{label}: leftover {name} in the data root");
            let coordination = path.join("coordination");
            let leftovers: Vec<_> = fs::read_dir(&coordination)
                .map(|it| it.map(|e| e.unwrap().file_name().into_string().unwrap()).collect())
                .unwrap_or_default();
            assert!(leftovers.is_empty(), "{label}: coordination leftovers {leftovers:?}");
            let vault: Vec<_> = fs::read_dir(path.join("vault"))
                .unwrap()
                .map(|e| e.unwrap().file_name().into_string().unwrap())
                .filter(|n| n.contains("lockwell-"))
                .collect();
            assert!(vault.is_empty(), "{label}: password change leftovers {vault:?}");
            packages.push(path);
        }
        packages
    }

    /// Check a consistent end state and say which one it is.
    fn assert_consistent(&self, workflow: Workflow, label: &str) -> EndState {
        assert!(self.ctx.journal.list().unwrap().is_empty(), "{label}: journal not empty");
        assert_eq!(plain_tree(&self.share.join(NEIGHBOUR)), Some(neighbour_tree()), "{label}: neighbour changed");
        for name in self.share_names() {
            for infix in [RETIRED_INFIX, RESTORING_INFIX, TEMP_INFIX] {
                if name.contains(infix) && !(workflow.keeps_original() && infix == RETIRED_INFIX) {
                    panic!("{label}: leftover {name}");
                }
            }
        }
        let packages = self.assert_data_root_clean(label);
        let original = self.original(workflow);
        let launcher = self.launcher_name();
        let has_data_root = self.data_root().exists();
        let expect_names = |mut names: Vec<&str>| {
            if has_data_root {
                names.push(RESERVED_DATA_DIR);
            }
            let mut names: Vec<String> = names.into_iter().map(String::from).collect();
            names.sort();
            names
        };
        match workflow {
            _ if workflow.is_protect() => {
                if self.launcher().exists() {
                    let vault = self.package_vault().unwrap_or_else(|| panic!("{label}: launcher doesn't resolve"));
                    assert_eq!(packages.len(), 1, "{label}: package folders");
                    assert_eq!(self.vault_content(&vault, &old_password()), original, "{label}: vault content");
                    assert!(!self.source().exists(), "{label}: plaintext source still exists");
                    let retired = self.retired_dirs();
                    if workflow.keeps_original() {
                        assert_eq!(retired.len(), 1, "{label}: kept original");
                        assert_eq!(self.cleartext(&retired[0]), original, "{label}: kept original content");
                        let kept = retired[0].file_name().unwrap().to_str().unwrap().to_string();
                        let mut want = expect_names(vec![launcher, NEIGHBOUR]);
                        want.push(kept);
                        want.sort();
                        assert_eq!(self.share_names(), want, "{label}: parent folder");
                    } else {
                        assert!(retired.is_empty(), "{label}: retired original left");
                        assert_eq!(self.share_names(), expect_names(vec![launcher, NEIGHBOUR]), "{label}: parent");
                    }
                    EndState::Done
                } else {
                    assert!(packages.is_empty(), "{label}: package folder without launcher");
                    assert_eq!(self.cleartext(&self.source()), original, "{label}: source content");
                    assert_eq!(
                        self.share_names(),
                        expect_names(vec![self.source_name(), NEIGHBOUR]),
                        "{label}: parent folder"
                    );
                    EndState::Undone
                }
            }
            Workflow::ChangePassword => {
                let vault = self.package_vault().unwrap_or_else(|| panic!("{label}: launcher doesn't resolve"));
                let old = vault_tree(&vault, &old_password());
                let new = vault_tree(&vault, &new_password());
                assert_eq!(packages.len(), 1, "{label}: package folders");
                assert_eq!(self.share_names(), expect_names(vec![LAUNCHER, NEIGHBOUR]), "{label}: parent folder");
                match (old, new) {
                    (Some(tree), None) => {
                        assert_eq!(Some(tree), original, "{label}: vault content");
                        EndState::Undone
                    }
                    (None, Some(tree)) => {
                        assert_eq!(Some(tree), original, "{label}: vault content");
                        EndState::Done
                    }
                    other => panic!("{label}: exactly one password must open the vault, got {other:?}"),
                }
            }
            _ => {
                let restored = self.restored();
                let with_restored = |mut names: Vec<&'static str>| {
                    names.extend(self.restored_names());
                    expect_names(names)
                };
                if self.launcher().exists() {
                    let vault = self.package_vault().unwrap_or_else(|| panic!("{label}: launcher doesn't resolve"));
                    assert_eq!(packages.len(), 1, "{label}: package folders");
                    assert_eq!(self.vault_content(&vault, &old_password()), original, "{label}: vault content");
                    if restored.is_some() {
                        assert_eq!(restored, original, "{label}: restored content");
                        assert_eq!(self.share_names(), with_restored(vec![launcher, NEIGHBOUR]), "{label}: parent");
                        if workflow.deletes_package() {
                            EndState::PackageKept
                        } else {
                            EndState::Done
                        }
                    } else {
                        assert_eq!(self.share_names(), expect_names(vec![launcher, NEIGHBOUR]), "{label}: parent");
                        EndState::Undone
                    }
                } else {
                    assert!(workflow.deletes_package(), "{label}: launcher removed");
                    assert!(packages.is_empty(), "{label}: package left without launcher");
                    assert_eq!(restored, original, "{label}: restored content");
                    assert_eq!(self.share_names(), with_restored(vec![NEIGHBOUR]), "{label}: parent folder");
                    EndState::Done
                }
            }
        }
    }
}

/// Fault points `workflow` reaches without faults, in order, with the occurrence number of
/// each (a point reached twice is listed twice).
fn fault_points(workflow: Workflow) -> Vec<(String, usize)> {
    let fx = Fixture::new(workflow);
    fx.setup(workflow);
    let before = fx.faults.seen().len();
    fx.run(workflow).unwrap_or_else(|e| panic!("{workflow:?} without faults: {e}"));
    let end = fx.assert_consistent(workflow, &format!("{workflow:?} without faults"));
    assert_eq!(end, EndState::Done, "{workflow:?} without faults");
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    fx.faults.seen()[before..]
        .iter()
        .map(|point| {
            let n = counts.entry(point.clone()).or_default();
            *n += 1;
            (point.clone(), *n)
        })
        .collect()
}

/// Interrupt `workflow` at one fault point, check the invariants, recover and check the
/// end state.
fn run_point(workflow: Workflow, fault: Fault, point: &str, occurrence: usize) {
    let label = format!("{workflow:?} {fault:?} at {point} #{occurrence}");
    let fx = Fixture::new(workflow);
    fx.setup(workflow);
    fx.faults.inject_nth(point, occurrence, fault);
    let result = fx.run(workflow);
    assert!(fx.faults.fired(), "{label}: the fault point was never reached");
    let error: LwError = match result {
        Ok(()) => panic!("{label}: the workflow reported success"),
        Err(error) => error,
    };
    match fault {
        Fault::Crash => assert!(is_injected_crash(&error), "{label}: {error}"),
        Fault::Fail(code) if error.code == code => {
            // Reporting the injected cause is only right when nothing is left to recover.
            assert!(fx.ctx.journal.list().unwrap().is_empty(), "{label}: {error} with a pending journal");
            assert_eq!(fx.assert_consistent(workflow, &label), EndState::Undone, "{label}: {error} but not undone");
        }
        Fault::Fail(_) => assert!(
            matches!(
                error.code,
                ErrorCode::RecoveryRequired | ErrorCode::WriteOutcomeUnknown | ErrorCode::PlaintextCleanupIncomplete
            ),
            "{label}: unexpected {error}"
        ),
    }
    fx.assert_no_loss(workflow, &label);
    fx.recover_all(&label);
    fx.assert_consistent(workflow, &label);
}

fn run_matrix(workflow: Workflow, fault: Fault) {
    let points = fault_points(workflow);
    assert!(points.len() > 10, "{workflow:?}: too few fault points recorded: {points:?}");
    let mut failures = Vec::new();
    for (point, occurrence) in &points {
        let run = std::panic::catch_unwind(|| run_point(workflow, fault, point, *occurrence));
        if let Err(panic) = run {
            let message = panic
                .downcast_ref::<String>()
                .cloned()
                .or_else(|| panic.downcast_ref::<&str>().map(|s| (*s).to_string()))
                .unwrap_or_default();
            failures.push(message);
        }
    }
    assert!(failures.is_empty(), "{} of {} points failed:\n{}", failures.len(), points.len(), failures.join("\n"));
}

/// Run `workflow` with `fault` at `point` and return the fixture for a targeted test.
fn interrupted(workflow: Workflow, point: &str, fault: Fault) -> Fixture {
    let fx = Fixture::new(workflow);
    fx.setup(workflow);
    fx.faults.inject(point, fault);
    let error = fx.run(workflow).unwrap_err();
    assert!(fx.faults.fired(), "{point} not reached");
    if fault == Fault::Crash {
        assert!(is_injected_crash(&error), "{error}");
    }
    fx
}

fn pending_op(fx: &Fixture) -> lockwell_core::OperationId {
    let pending = crate::list_pending(&fx.ctx).unwrap().operations;
    assert_eq!(pending.len(), 1);
    pending[0].operation_id
}

fn recover_with(fx: &Fixture, decision: RecoveryDecision) -> LwResult<crate::RecoveryOutcome> {
    crate::recover(&fx.ctx, pending_op(fx), Some(&old_password()), decision, &mut NoProgress, &CancelToken::new())
}

fn only_entry(dir: &Path, prefix: &str) -> PathBuf {
    let found: Vec<_> = fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.file_name().unwrap().to_str().unwrap().starts_with(prefix))
        .collect();
    assert_eq!(found.len(), 1, "{prefix} in {}", dir.display());
    found.into_iter().next().unwrap()
}

/// A rollback interrupted while it removed the staging package (vault gone, the marker
/// file gone, empty folders left) can run again.
#[test]
fn interrupted_staging_removal_can_be_rolled_back_again() {
    let fx = interrupted(Workflow::ProtectDelete, "protect:after-copying", Fault::Crash);
    let stage = only_entry(&fx.data_root(), ".staging-");
    fs::remove_dir_all(stage.join("vault")).unwrap();
    fs::remove_file(stage.join("coordination").join("txn.json")).unwrap();
    assert_eq!(recover_with(&fx, RecoveryDecision::Automatic).unwrap().state, lockwell_core::ItemState::Unprotected);
    assert_eq!(fx.assert_consistent(Workflow::ProtectDelete, "staging"), EndState::Undone);
}

/// A staging package that holds data but no marker of this conversion is never removed.
#[test]
fn staging_with_data_but_no_marker_is_kept() {
    let fx = interrupted(Workflow::ProtectDelete, "protect:after-copying", Fault::Crash);
    let stage = only_entry(&fx.data_root(), ".staging-");
    fs::remove_file(stage.join("coordination").join("txn.json")).unwrap();
    assert_eq!(recover_with(&fx, RecoveryDecision::Automatic).unwrap_err().code, ErrorCode::RecoveryRequired);
    assert!(stage.join("vault").join("vault.cryptomator").is_file(), "staging vault kept");
    assert_eq!(plain_tree(&fx.source()), Some(original_tree()));
}

/// A restore rollback interrupted while it removed the restoring folder (plaintext gone,
/// the marker gone, the folder left) can run again. A restoring folder that still holds
/// plaintext but lost its marker is never removed.
#[test]
fn interrupted_restore_staging_removal() {
    let fx = interrupted(Workflow::RestoreKeepPackage, "removeProtection:after-publishing", Fault::Crash);
    let stage = only_entry(&fx.share, &format!("{RESTORED}{RESTORING_INFIX}"));
    fs::remove_file(stage.join("txn.json")).unwrap();
    assert_eq!(recover_with(&fx, RecoveryDecision::Automatic).unwrap_err().code, ErrorCode::RecoveryRequired);
    assert_eq!(plain_tree(&stage.join("content")), Some(original_tree()), "unmarked plaintext copy kept");
    fs::remove_dir_all(stage.join("content")).unwrap();
    assert_eq!(recover_with(&fx, RecoveryDecision::Automatic).unwrap().state, lockwell_core::ItemState::Locked);
    assert_eq!(fx.assert_consistent(Workflow::RestoreKeepPackage, "restore staging"), EndState::Undone);
}

/// Package deletion interrupted while the quarantined package was being removed (part of
/// it already gone) finishes with RollForward, after checking the restored folder again.
#[test]
fn interrupted_tombstone_removal_can_finish() {
    let fx = interrupted(Workflow::RestoreDeletePackage, "removeProtection:after-deleting", Fault::Crash);
    let tombstone = only_entry(&fx.data_root(), ".deleting-");
    fs::remove_dir_all(tombstone.join("coordination")).unwrap();
    assert_eq!(recover_with(&fx, RecoveryDecision::Automatic).unwrap_err().code, ErrorCode::RecoveryRequired);
    let done = recover_with(&fx, RecoveryDecision::RollForward).unwrap();
    assert_eq!(done.state, lockwell_core::ItemState::Unprotected);
    assert_eq!(fx.assert_consistent(Workflow::RestoreDeletePackage, "tombstone"), EndState::Done);
}

/// The same, but the restored folder changed in the meantime: the rest of the encrypted
/// copy is never deleted.
#[test]
fn interrupted_tombstone_removal_never_deletes_when_the_restore_changed() {
    let fx = interrupted(Workflow::RestoreDeletePackage, "removeProtection:after-deleting", Fault::Crash);
    let tombstone = only_entry(&fx.data_root(), ".deleting-");
    fs::remove_dir_all(tombstone.join("coordination")).unwrap();
    fs::write(fx.share.join(RESTORED).join("zero.txt"), b"edited").unwrap();
    assert!(recover_with(&fx, RecoveryDecision::RollForward).is_err());
    assert!(tombstone.join("vault").join("vault.cryptomator").is_file(), "encrypted copy kept");
}

/// After the restored folder was published, the user may already be using it. Recovery
/// keeps the package and finishes instead of getting stuck on the changed folder, and never
/// deletes the package on the strength of a folder that no longer matches.
#[test]
fn recovery_after_publish_tolerates_a_changed_restored_folder() {
    for workflow in [Workflow::RestoreKeepPackage, Workflow::RestoreDeletePackage] {
        let fx = interrupted(workflow, "removeProtection:before-published", Fault::Crash);
        let added = fx.share.join(RESTORED).join("new notes.txt");
        fs::write(&added, b"written after the restore").unwrap();
        if workflow == Workflow::RestoreDeletePackage {
            assert!(recover_with(&fx, RecoveryDecision::RollForward).is_err(), "{workflow:?}");
            assert!(fx.package_vault().is_some_and(|v| vault_tree(&v, &old_password()) == Some(original_tree())));
        }
        let outcome = recover_with(&fx, RecoveryDecision::Automatic).unwrap_or_else(|e| panic!("{workflow:?}: {e}"));
        assert_eq!(outcome.state, lockwell_core::ItemState::Unprotected, "{workflow:?}");
        assert_eq!(fs::read(&added).unwrap(), b"written after the restore", "{workflow:?}");
        fs::remove_file(&added).unwrap();
        let end = fx.assert_consistent(workflow, &format!("{workflow:?} changed restore"));
        assert!(matches!(end, EndState::Done | EndState::PackageKept), "{workflow:?}: {end:?}");
        assert!(fx.package_vault().is_some(), "{workflow:?}: package kept");
    }
}

/// A destination that appeared while the restoring folder still holds the content wasn't
/// published by this restore: recovery rolls back and leaves it alone.
#[test]
fn recovery_leaves_a_foreign_destination_alone() {
    let fx = interrupted(Workflow::RestoreKeepPackage, "removeProtection:after-publishing", Fault::Crash);
    let foreign = fx.share.join(RESTORED);
    fs::create_dir(&foreign).unwrap();
    fs::write(foreign.join("mine.txt"), b"someone else's folder").unwrap();
    let outcome = recover_with(&fx, RecoveryDecision::Automatic).unwrap();
    assert_eq!(outcome.state, lockwell_core::ItemState::Locked);
    assert_eq!(fs::read(foreign.join("mine.txt")).unwrap(), b"someone else's folder");
    fs::remove_dir_all(&foreign).unwrap();
    assert_eq!(fx.assert_consistent(Workflow::RestoreKeepPackage, "foreign"), EndState::Undone);
}

/// With the keep-original policy nothing is deleted, so a kept original the user changed
/// after a crash past the commit point doesn't block finishing the conversion. With the
/// delete policy the same change stops the cleanup and keeps both copies.
#[test]
fn kept_original_may_change_before_recovery() {
    for workflow in [Workflow::ProtectKeep, Workflow::ProtectDelete] {
        let fx = interrupted(workflow, "protect:before-published", Fault::Crash);
        let retired = fx.retired_dirs().pop().unwrap();
        fs::write(retired.join("zero.txt"), b"edited after the crash").unwrap();
        let result = recover_with(&fx, RecoveryDecision::Automatic);
        if workflow == Workflow::ProtectKeep {
            result.unwrap_or_else(|e| panic!("{workflow:?}: {e}"));
            assert!(fx.ctx.journal.list().unwrap().is_empty());
            assert_eq!(fs::read(retired.join("zero.txt")).unwrap(), b"edited after the crash");
            assert!(fx.package_vault().is_some_and(|v| vault_tree(&v, &old_password()) == Some(original_tree())));
        } else {
            assert_eq!(result.unwrap_err().code, ErrorCode::SourceChanged);
            assert_eq!(fs::read(retired.join("zero.txt")).unwrap(), b"edited after the crash");
            assert!(fx.vault_dirs().iter().any(|v| vault_tree(v, &old_password()) == Some(original_tree())));
        }
    }
}

/// Runbook section 4.2 after a crash past the commit point: the user checks the encrypted
/// copy and deletes the retired original by hand (or moves it). Recovery checks the vault
/// with the password, finds nothing to delete, finishes and says so, with either cleanup
/// policy. Without the vault check it never finishes.
#[test]
fn recovery_finishes_when_the_retired_original_is_gone() {
    for workflow in
        [Workflow::ProtectDelete, Workflow::ProtectKeep, Workflow::ProtectFileDelete, Workflow::ProtectFileKeep]
    {
        for point in ["protect:before-promoted", "protect:after-promoted", "protect:after-published"] {
            let label = format!("{workflow:?} at {point}");
            let fx = interrupted(workflow, point, Fault::Crash);
            let retired = fx.retired_dirs().pop().unwrap_or_else(|| panic!("{label}: no retired original"));
            let op = pending_op(&fx);
            if fx.kind == ItemKind::Directory {
                fs::remove_dir_all(&retired).unwrap();
            } else {
                fs::remove_file(&retired).unwrap();
            }
            let without_password =
                crate::recover(&fx.ctx, op, None, RecoveryDecision::Automatic, &mut NoProgress, &CancelToken::new());
            assert_eq!(without_password.unwrap_err().code, ErrorCode::RecoveryRequired, "{label}: vault unchecked");

            let outcome = recover_with(&fx, RecoveryDecision::Automatic).unwrap_or_else(|e| panic!("{label}: {e}"));
            assert_eq!(outcome.state, lockwell_core::ItemState::Locked, "{label}");
            assert!(outcome.message.contains("no longer at"), "{label}: {}", outcome.message);
            assert!(outcome.message.contains("deleted nothing"), "{label}: {}", outcome.message);
            // The same end state as a conversion that deleted its original.
            let done = if fx.kind == ItemKind::Directory {
                Workflow::ProtectDelete
            } else {
                Workflow::ProtectFileDelete
            };
            assert_eq!(fx.assert_consistent(done, &label), EndState::Done, "{label}");
        }
    }
}

/// Set the modification time of `path`, a file or a folder, to an hour ago: something a
/// device wrote long before, by the share's clock.
pub(crate) fn backdate(path: &Path) {
    let mut options = fs::OpenOptions::new();
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        // FILE_WRITE_ATTRIBUTES, and FILE_FLAG_BACKUP_SEMANTICS so a folder opens too.
        options.access_mode(0x100).custom_flags(0x0200_0000);
    }
    #[cfg(not(windows))]
    options.read(true);
    let an_hour_ago = std::time::SystemTime::now() - std::time::Duration::from_secs(3600);
    options.open(path).unwrap().set_modified(an_hour_ago).unwrap();
}

/// Clear the protect claim of the fixture's folder through the guided clear, as
/// `lockwell recover-claim <folder> --yes` does, after it was left long enough ago.
fn clear_protect_claim(fx: &Fixture) {
    let claim = fx.data_root().join(".conversion").join("claim");
    for path in [claim.join("claim.json"), claim.clone()] {
        if path.exists() {
            backdate(&path);
        }
    }
    let report = crate::stale_claim::inspect_conversion_claim(&fx.ctx, &fx.share).unwrap();
    let request = crate::stale_claim::ClearConversionClaimRequest {
        folder: fx.share.clone(),
        observed: report.claim,
        confirmed: true,
    };
    assert!(crate::stale_claim::clear_stale_conversion_claim(&fx.ctx, request).unwrap().cleared);
    assert!(!claim.exists());
}

/// A conversion claim folder without a readable record (a protect stopped between creating
/// the folder and writing its record, or the disk filled up) matches no conversion. It never
/// leaves a journal record that can't finish, protect says how to clear it, and clearing it
/// with `lockwell recover-claim <folder>`, or by hand as the runbook describes, lets protect
/// run again.
#[test]
fn a_broken_conversion_claim_never_leaves_a_stuck_journal_record() {
    let fx = Fixture::new(Workflow::ProtectDelete);
    let claim = fx.data_root().join(".conversion").join("claim");
    fs::create_dir_all(&claim).unwrap();
    for record in [None, Some(&b"{ cut off by a full disk"[..])] {
        if let Some(bytes) = record {
            fs::write(claim.join("claim.json"), bytes).unwrap();
        }
        let error = fx.protect(OriginalPolicy::Delete).unwrap_err();
        assert_eq!(error.code, ErrorCode::ItemBusy, "{error}");
        assert!(error.message.contains("lockwell recover-claim and this folder"), "{error}");
        assert!(fx.ctx.journal.list().unwrap().is_empty(), "no journal record is left behind");
        assert_eq!(plain_tree(&fx.source()), Some(original_tree()));
        assert!(claim.is_dir(), "a claim nothing proves is this protect's is left alone");
    }
    clear_protect_claim(&fx);
    fx.protect(OriginalPolicy::Delete).unwrap();
    assert_eq!(fx.assert_consistent(Workflow::ProtectDelete, "after the guided clear"), EndState::Done);

    // A protect stopped right after it took its claim, before it journaled the claim's token,
    // and the claim's record was lost since (it never reached the disk).
    let fx = interrupted(Workflow::ProtectDelete, "protect:before-claimed", Fault::Crash);
    let claim = fx.data_root().join(".conversion").join("claim");
    fs::write(claim.join("claim.json"), b"").unwrap();
    let outcome = recover_with(&fx, RecoveryDecision::Automatic).unwrap();
    assert_eq!(outcome.state, lockwell_core::ItemState::Unprotected);
    assert!(fx.ctx.journal.list().unwrap().is_empty());
    assert!(claim.is_dir(), "left for the guided clear");
    fs::remove_dir_all(&claim).unwrap();
    fx.protect(OriginalPolicy::Delete).unwrap();
    assert_eq!(fx.assert_consistent(Workflow::ProtectDelete, "after recovery and the manual clear"), EndState::Done);
}

/// Recovery doesn't need the conversion's claim on the folder once it has staging or a
/// package: whatever it removes or renames carries the operation ID and is checked against
/// the journal and the verified vault. A claim that was removed, or whose record was damaged
/// since, never makes it refuse for good. A damaged one is left for the guided clear.
#[test]
fn recovery_doesnt_need_the_conversion_claim_once_it_has_staging() {
    for (point, damage, end) in [
        ("protect:after-copying", "removed", EndState::Undone),
        ("protect:after-copying", "damaged", EndState::Undone),
        ("protect:after-retired", "damaged", EndState::Undone),
        ("protect:after-promoted", "removed", EndState::Done),
        ("protect:after-published", "damaged", EndState::Done),
    ] {
        let label = format!("{point}, claim {damage}");
        let fx = interrupted(Workflow::ProtectDelete, point, Fault::Crash);
        let claim = fx.data_root().join(".conversion").join("claim");
        if damage == "removed" {
            fs::remove_dir_all(&claim).unwrap();
        } else {
            fs::write(claim.join("claim.json"), b"{ damaged by a sync conflict").unwrap();
        }
        recover_with(&fx, RecoveryDecision::Automatic).unwrap_or_else(|e| panic!("{label}: {e}"));
        assert!(fx.ctx.journal.list().unwrap().is_empty(), "{label}");
        assert_eq!(claim.is_dir(), damage == "damaged", "{label}: only this conversion's claim is removed");
        if damage == "damaged" {
            clear_protect_claim(&fx);
        }
        assert_eq!(fx.assert_consistent(Workflow::ProtectDelete, &label), end, "{label}");
    }
}

/// Recovery runbook section 4.2 for a conversion that promoted its package but never
/// published its launcher (or whose item doesn't open): the user renames the retired
/// original back. Recovery then keeps both, deletes nothing, clears the operation's records
/// and claim, and says what's left. `--finish` is refused. Deleting the leftover package by
/// hand leaves the folder as it was before the protect.
#[test]
fn recovery_keeps_an_original_renamed_back_after_the_package_was_promoted() {
    for workflow in [Workflow::ProtectDelete, Workflow::ProtectKeep, Workflow::ProtectFileDelete] {
        for point in ["protect:before-promoted", "protect:after-promoted", "protect:after-published"] {
            let label = format!("{workflow:?} at {point}");
            let fx = interrupted(workflow, point, Fault::Crash);
            let retired = fx.retired_dirs().pop().unwrap_or_else(|| panic!("{label}: no retired original"));
            fs::rename(&retired, fx.source()).unwrap();
            let package =
                fx.vault_dirs().pop().unwrap_or_else(|| panic!("{label}: no package")).parent().unwrap().to_path_buf();
            let launcher = fx.launcher().exists();

            let finish = recover_with(&fx, RecoveryDecision::RollForward).unwrap_err();
            assert_eq!(finish.code, ErrorCode::RecoveryRequired, "{label}: {finish}");
            assert!(finish.message.contains("without --finish"), "{label}: {finish}");
            let outcome = recover_with(&fx, RecoveryDecision::Automatic).unwrap_or_else(|e| panic!("{label}: {e}"));
            assert_eq!(outcome.state, lockwell_core::ItemState::Unprotected, "{label}");
            assert!(outcome.message.contains(&fx.source().display().to_string()), "{label}: {}", outcome.message);
            assert!(outcome.message.contains(&package.display().to_string()), "{label}: {}", outcome.message);
            assert!(outcome.message.contains("Nothing was deleted"), "{label}: {}", outcome.message);
            if launcher {
                assert!(outcome.message.contains(&fx.launcher().display().to_string()), "{label}");
            } else {
                assert!(outcome.message.contains("isn't used by anything"), "{label}: {}", outcome.message);
            }

            // Nothing was deleted, and nothing of the operation is left.
            assert!(fx.ctx.journal.list().unwrap().is_empty(), "{label}");
            assert_eq!(fx.cleartext(&fx.source()), fx.original(workflow), "{label}: the original");
            assert_eq!(fx.vault_content(&package.join("vault"), &old_password()), fx.original(workflow), "{label}");
            assert!(!package.join("coordination").join("txn.json").exists(), "{label}: the marker was cleared");
            assert!(lockwell_coordinator::inspect(&fx.data_root().join(".conversion")).unwrap().is_free(), "{label}");
            assert_eq!(fx.launcher().exists(), launcher, "{label}: a launcher is never removed");

            // The user checks the original, then deletes what the message named.
            if launcher {
                fs::remove_file(fx.launcher()).unwrap();
            }
            fs::remove_dir_all(&package).unwrap();
            assert_eq!(fx.assert_consistent(workflow, &label), EndState::Undone, "{label}");
            fx.protect(OriginalPolicy::Delete).unwrap_or_else(|e| panic!("{label}: protecting again: {e}"));
        }
    }
}

#[test]
fn recovery_preserves_an_unrelated_replacement_at_the_source_name() {
    for workflow in [Workflow::ProtectDelete, Workflow::ProtectFileDelete] {
        let fx = interrupted(workflow, "protect:after-published", Fault::Crash);
        let moved = fx.share.join("Moved original");
        fs::rename(fx.retired_dirs().pop().unwrap(), &moved).unwrap();
        let source = fx.source();
        if fx.kind == ItemKind::Directory {
            fs::create_dir(&source).unwrap();
        }
        let file = if fx.kind == ItemKind::Directory {
            source.join("new.txt")
        } else {
            source
        };
        fs::write(&file, b"unrelated data").unwrap();

        let outcome = recover_with(&fx, RecoveryDecision::Automatic).unwrap();
        assert_eq!(outcome.state, lockwell_core::ItemState::Locked);
        assert!(outcome.message.contains("separate unencrypted data"), "{}", outcome.message);
        assert!(!outcome.message.contains("you can delete"), "{}", outcome.message);
        assert_eq!(fs::read(file).unwrap(), b"unrelated data");
        assert_eq!(fx.cleartext(&moved), fx.original(workflow));
        assert_eq!(fx.vault_content(&fx.package_vault().unwrap(), &old_password()), fx.original(workflow));
        assert!(fx.ctx.journal.list().unwrap().is_empty());
    }
}

#[test]
fn rollback_keeps_verified_staging_if_the_renamed_back_original_changed() {
    for workflow in [Workflow::ProtectDelete, Workflow::ProtectFileDelete] {
        let fx = interrupted(workflow, "protect:after-retired", Fault::Crash);
        let source = fx.source();
        fs::rename(fx.retired_dirs().pop().unwrap(), &source).unwrap();
        let edited = if fx.kind == ItemKind::Directory {
            source.join("nested/content.txt")
        } else {
            source
        };
        fs::write(&edited, b"edited original").unwrap();

        let error = recover_with(&fx, RecoveryDecision::Automatic).unwrap_err();
        assert_eq!(error.code, ErrorCode::RecoveryRequired);
        assert!(error.message.contains("encrypted staging copy was kept"));
        assert_eq!(fs::read(edited).unwrap(), b"edited original");
        assert_eq!(fx.vault_content(&fx.vault_dirs().pop().unwrap(), &old_password()), fx.original(workflow));
        assert_eq!(fx.ctx.journal.list().unwrap().len(), 1);
    }
}

/// `chflags uchg` (Finder's Locked box) on a path for as long as it lives. Dropping it
/// unlocks again, also when the test fails, so the temp folder can be removed.
#[cfg(target_os = "macos")]
struct FinderLock(PathBuf);

#[cfg(target_os = "macos")]
impl FinderLock {
    fn new(path: &Path) -> Self {
        assert!(Self::chflags("uchg", path), "chflags uchg {}", path.display());
        FinderLock(path.to_path_buf())
    }

    fn chflags(flag: &str, path: &Path) -> bool {
        std::process::Command::new("/usr/bin/chflags").arg(flag).arg(path).status().is_ok_and(|status| status.success())
    }
}

#[cfg(target_os = "macos")]
impl Drop for FinderLock {
    fn drop(&mut self) {
        Self::chflags("nouchg", &self.0);
    }
}

#[cfg(target_os = "macos")]
#[test]
fn a_finder_locked_child_can_be_kept_with_the_original() {
    let fx = Fixture::new(Workflow::ProtectKeep);
    let source = fx.source();
    let child = "nested/content.txt";
    let mut locked = FinderLock::new(&source.join(child));
    let preflight = crate::selection::preflight_folder(&fx.ctx, &source).unwrap();
    assert!(preflight.warnings.iter().any(crate::selection::only_blocks_cleanup));
    assert_eq!(fx.protect(OriginalPolicy::Delete).unwrap_err().code, ErrorCode::PermissionDenied);

    fx.protect(OriginalPolicy::Keep).unwrap();
    let retired = fx.retired_dirs().pop().unwrap();
    locked.0 = retired.join(child);
    assert_eq!(fx.cleartext(&retired), fx.original(Workflow::ProtectKeep));
    assert_eq!(fx.vault_content(&fx.package_vault().unwrap(), &old_password()), fx.original(Workflow::ProtectKeep));
}

/// Locks `rel` in the retired original when the protect reaches `point`: a file the user
/// locked in Finder after the protect checked the folder.
#[cfg(target_os = "macos")]
struct LockInRetired {
    point: &'static str,
    rel: &'static str,
    share: PathBuf,
    locked: std::sync::Mutex<Option<FinderLock>>,
}

#[cfg(target_os = "macos")]
impl crate::context::FaultInjector for LockInRetired {
    fn at(&self, point: &str) -> Option<Fault> {
        if point == self.point {
            let retired = fs::read_dir(&self.share)
                .unwrap()
                .map(|entry| entry.unwrap().path())
                .find(|path| path.file_name().unwrap().to_str().unwrap().contains(RETIRED_INFIX))
                .expect("a retired original");
            let target = if self.rel.is_empty() {
                retired
            } else {
                retired.join(self.rel)
            };
            *self.locked.lock().unwrap() = Some(FinderLock::new(&target));
        }
        None
    }
}

/// A file locked in Finder (`chflags uchg`) stops the cleanup of the original. Protect and
/// recovery both name it, relative to the retired original, and say how to unlock it and to
/// run recovery again. Once it's unlocked, recovery carries on where the cleanup stopped,
/// also when part of the original was deleted already.
#[cfg(target_os = "macos")]
#[test]
fn a_file_locked_in_finder_stops_the_cleanup_until_its_unlocked() {
    let check = |error: &LwError, named: &str, label: &str| {
        assert_eq!(error.code, ErrorCode::PlaintextCleanupIncomplete, "{label}: {error}");
        for text in [named, "locked in Finder", "chflags nouchg", "lockwell recover", "--with-password"] {
            assert!(error.message.contains(text), "{label}: no '{text}' in {error}");
        }
    };
    // Locked after the protect checked the folder, before its cleanup.
    for (workflow, rel) in [(Workflow::ProtectDelete, "nested/content.txt"), (Workflow::ProtectFileDelete, "")] {
        let label = format!("{workflow:?} in protect");
        let mut fx = Fixture::new(workflow);
        let lock = Arc::new(LockInRetired {
            point: "protect:after-published",
            rel,
            share: fx.share.clone(),
            locked: std::sync::Mutex::new(None),
        });
        fx.ctx.faults = lock.clone();
        let error = fx.run(workflow).unwrap_err();
        let retired = fx.retired_dirs().pop().unwrap();
        let named = if rel.is_empty() {
            format!("'{}'", retired.file_name().unwrap().to_str().unwrap())
        } else {
            format!("'{rel}'")
        };
        check(&error, &named, &label);
        assert_eq!(fx.cleartext(&retired), fx.original(workflow), "{label}: nothing was deleted");
        let op = pending_op(&fx);
        assert!(error.message.contains(&op.to_string()), "{label}: {error}");
        // Recovery says the same until it's unlocked.
        check(&recover_with(&fx, RecoveryDecision::Automatic).unwrap_err(), &named, &label);
        drop(lock.locked.lock().unwrap().take());
        assert_eq!(recover_with(&fx, RecoveryDecision::Automatic).unwrap().state, lockwell_core::ItemState::Locked);
        assert_eq!(fx.assert_consistent(workflow, &label), EndState::Done, "{label}");
    }

    // Stopped part-way through the cleanup, which had deleted 1 file already.
    let fx = interrupted(Workflow::ProtectDelete, "protect:after-cleaning", Fault::Crash);
    let retired = fx.retired_dirs().pop().unwrap();
    fs::remove_file(retired.join("zero.txt")).unwrap();
    let lock = FinderLock::new(&retired.join("nested").join("content.txt"));
    let error = recover_with(&fx, RecoveryDecision::Automatic).unwrap_err();
    check(&error, "'nested/content.txt'", "part-way");
    assert!(retired.join("nested").join("content.txt").is_file());
    drop(lock);
    assert_eq!(recover_with(&fx, RecoveryDecision::Automatic).unwrap().state, lockwell_core::ItemState::Locked);
    assert_eq!(fx.assert_consistent(Workflow::ProtectDelete, "part-way"), EndState::Done);

    // Rolling back renames the original back and deletes none of it: a locked file there
    // doesn't stop it.
    let fx = interrupted(Workflow::ProtectDelete, "protect:after-retired", Fault::Crash);
    let retired = fx.retired_dirs().pop().unwrap();
    let lock = FinderLock::new(&retired.join("nested").join("content.txt"));
    let rolled_back = recover_with(&fx, RecoveryDecision::Automatic);
    // The locked file moved with the original: unlock it there when the test ends.
    let _moved = rolled_back.is_ok().then(|| {
        std::mem::forget(lock);
        FinderLock(fx.source().join("nested").join("content.txt"))
    });
    assert_eq!(rolled_back.unwrap().state, lockwell_core::ItemState::Unprotected);
    assert_eq!(fx.assert_consistent(Workflow::ProtectDelete, "rollback"), EndState::Undone);
}

/// The user renamed what was left of the retired original back to its own name after the
/// cleanup had started deleting it (phase `cleaning`), and maybe changed it. Recovery checks
/// the vault with the password, finishes as Locked, never touches what's at the original
/// name, and says it's an unencrypted copy that may be incomplete. The same goes for
/// something put at the original name after the cleanup finished (phase `complete`).
#[test]
fn recovery_finishes_around_a_partly_deleted_original_renamed_back() {
    for workflow in [Workflow::ProtectDelete, Workflow::ProtectFileDelete] {
        for point in ["protect:after-cleaning", "protect:after-complete"] {
            let label = format!("{workflow:?} at {point}");
            let fx = interrupted(workflow, point, Fault::Crash);
            let source = fx.source();
            if let Some(retired) = fx.retired_dirs().pop() {
                // What the cleanup had deleted before it stopped.
                if fx.kind == ItemKind::Directory {
                    fs::remove_file(retired.join("zero.txt")).unwrap();
                }
                fs::rename(&retired, &source).unwrap();
            } else if fx.kind == ItemKind::Directory {
                fs::create_dir(&source).unwrap();
            }
            // The user changed it since.
            let changed = if fx.kind == ItemKind::Directory {
                source.join("nested").join("content.txt")
            } else {
                source.clone()
            };
            if fx.kind == ItemKind::Directory {
                fs::create_dir_all(changed.parent().unwrap()).unwrap();
            }
            fs::write(&changed, b"changed by the user").unwrap();
            let op = pending_op(&fx);

            if point == "protect:after-cleaning" {
                let unchecked = crate::recover(
                    &fx.ctx,
                    op,
                    None,
                    RecoveryDecision::Automatic,
                    &mut NoProgress,
                    &CancelToken::new(),
                );
                assert_eq!(unchecked.unwrap_err().code, ErrorCode::RecoveryRequired, "{label}: the vault is checked");
            }
            let outcome = recover_with(&fx, RecoveryDecision::Automatic).unwrap_or_else(|e| panic!("{label}: {e}"));
            assert_eq!(outcome.state, lockwell_core::ItemState::Locked, "{label}");
            let source_text = source.display().to_string();
            let what = match point {
                "protect:after-cleaning" => "may be incomplete because cleanup had started",
                _ => "separate unencrypted data",
            };
            for text in [source_text.as_str(), what, "Lockwell left"] {
                assert!(outcome.message.contains(text), "{label}: no '{text}' in {}", outcome.message);
            }
            assert!(!outcome.message.contains("you can delete"), "{label}: {}", outcome.message);
            assert_eq!(fs::read(&changed).unwrap(), b"changed by the user", "{label}: the user's copy is untouched");
            assert!(fx.ctx.journal.list().unwrap().is_empty(), "{label}");
            let vault = fx.package_vault().unwrap_or_else(|| panic!("{label}: the launcher resolves"));
            assert_eq!(fx.vault_content(&vault, &old_password()), fx.original(workflow), "{label}: the encrypted copy");

            // Once the user deleted the copy, everything is as after a finished protect.
            if fx.kind == ItemKind::Directory {
                fs::remove_dir_all(&source).unwrap();
            } else {
                fs::remove_file(&source).unwrap();
            }
            assert_eq!(fx.assert_consistent(workflow, &label), EndState::Done, "{label}");
        }
    }
}

/// A package deletion that got past removing the package (phase `deleted`), or whose
/// quarantined copy someone removed at phase `deleting`: nothing is left to delete, so the
/// restored item no longer matters. Recovery finishes even when the user moved or changed
/// it since, and says so.
#[test]
fn recovery_finishes_once_the_package_is_gone_whatever_happened_to_the_restore() {
    for workflow in [Workflow::RestoreDeletePackage, Workflow::RestoreFileDeletePackage] {
        for (point, change) in [
            ("removeProtection:after-deleted", "moved"),
            ("removeProtection:after-deleted", "changed"),
            ("removeProtection:after-deleting", "moved"),
            ("removeProtection:after-deleting", "changed"),
        ] {
            let label = format!("{workflow:?} at {point}, {change}");
            let fx = interrupted(workflow, point, Fault::Crash);
            for tombstone in fs::read_dir(fx.data_root()).unwrap().map(|e| e.unwrap().path()) {
                if tombstone.file_name().unwrap().to_str().unwrap().starts_with(".deleting-") {
                    fs::remove_dir_all(tombstone).unwrap();
                }
            }
            let restored = fx.share.join(fx.restored_names()[0]);
            if change == "moved" {
                fs::rename(&restored, fx.share.join("Moved by the user")).unwrap();
            } else if fx.kind == ItemKind::Directory {
                fs::write(restored.join("zero.txt"), b"edited after the restore").unwrap();
            } else {
                fs::write(&restored, b"edited after the restore").unwrap();
            }
            assert_eq!(recover_with(&fx, RecoveryDecision::RollBack).unwrap_err().code, ErrorCode::RecoveryRequired);
            let outcome = recover_with(&fx, RecoveryDecision::Automatic).unwrap_or_else(|e| panic!("{label}: {e}"));
            assert_eq!(outcome.state, lockwell_core::ItemState::Unprotected, "{label}");
            let says = if change == "moved" {
                "no longer at"
            } else {
                "changed after the restore"
            };
            assert!(outcome.message.contains(says), "{label}: {}", outcome.message);
            assert!(fx.ctx.journal.list().unwrap().is_empty(), "{label}");
            assert!(!fx.launcher().exists(), "{label}: the launcher went with the package");
            assert!(!fx.data_root().exists(), "{label}: the empty data root is removed");
        }
    }
}

/// A password change that recovery finishes puts the reminder it was asked for in place, as
/// the change itself would have: the new one, or none, since the old one describes the old
/// password. One that recovery rolls back keeps the old reminder.
#[test]
fn a_password_change_finished_by_recovery_applies_its_reminder() {
    for (point, requested, after) in [
        ("changePassword:after-committed", Some("the new hint"), Some("the new hint")),
        ("changePassword:after-committed", None, None),
        // Committed, but the journal still says `committing`.
        ("changePassword:before-committed", Some("the new hint"), Some("the new hint")),
        // Not committed yet: rolled back.
        ("changePassword:after-committing", Some("the new hint"), Some("synthetic reminder")),
        ("changePassword:after-staged", Some("the new hint"), Some("synthetic reminder")),
    ] {
        let label = format!("{point} asking for {requested:?}");
        let fx = Fixture::new(Workflow::ChangePassword);
        fx.setup(Workflow::ChangePassword);
        let reminder = || crate::reminder::item_reminder(&fx.launcher()).unwrap();
        assert_eq!(reminder().as_deref(), Some("synthetic reminder"), "{label}");
        fx.faults.inject(point, Fault::Crash);
        let crashed = change_password(
            &fx.ctx,
            ChangePasswordRequest {
                launcher: fx.launcher(),
                old: old_password(),
                new: new_password(),
                confirmation: new_password(),
                reminder: requested.map(str::to_string),
            },
            &mut NoProgress,
            &CancelToken::new(),
        );
        assert!(is_injected_crash(&crashed.unwrap_err()), "{label}");
        fx.recover_all(&label);
        assert_eq!(reminder().as_deref(), after, "{label}");
        fx.assert_consistent(Workflow::ChangePassword, &label);
    }
}

/// A failed attempt (wrong password) whose own rollback fails reports
/// `RECOVERY_REQUIRED`, not the rollback's network error, and recovery then finishes it.
#[test]
fn failed_abort_reports_recovery_required() {
    let fx = Fixture::new(Workflow::ChangePassword);
    fx.setup(Workflow::ChangePassword);
    fx.faults.inject("changePassword:before-aborted", Fault::Fail(ErrorCode::NetworkUnavailable));
    let error = change_password(
        &fx.ctx,
        ChangePasswordRequest {
            launcher: fx.launcher(),
            old: Secret::from_string("not the folder password".into()),
            new: new_password(),
            confirmation: new_password(),
            reminder: None,
        },
        &mut NoProgress,
        &CancelToken::new(),
    )
    .unwrap_err();
    assert!(fx.faults.fired());
    assert_eq!(error.code, ErrorCode::RecoveryRequired, "{error}");
    assert!(error.message.contains(ErrorCode::AuthFailedOrKeyMetadataInvalid.as_str()), "{error}");
    fx.recover_all("abort");
    assert_eq!(fx.assert_consistent(Workflow::ChangePassword, "abort"), EndState::Undone);
}

/// Wrong passwords are reported as wrong passwords by every workflow and by recovery,
/// never as damage, and nothing changes.
#[test]
fn wrong_password_is_never_reported_as_damage() {
    let wrong = || Secret::from_string("not the folder password".into());
    let fx = Fixture::new(Workflow::ChangePassword);
    fx.setup(Workflow::ChangePassword);
    let change = change_password(
        &fx.ctx,
        ChangePasswordRequest {
            launcher: fx.launcher(),
            old: wrong(),
            new: new_password(),
            confirmation: new_password(),
            reminder: None,
        },
        &mut NoProgress,
        &CancelToken::new(),
    );
    assert_eq!(change.unwrap_err().code, ErrorCode::AuthFailedOrKeyMetadataInvalid);
    let restore = remove_protection(
        &fx.ctx,
        RemoveProtectionRequest {
            launcher: fx.launcher(),
            password: wrong(),
            destination_name: Some(RESTORED.into()),
            delete_package: true,
            acknowledged_plaintext: true,
        },
        &mut NoProgress,
        &CancelToken::new(),
    );
    assert_eq!(restore.unwrap_err().code, ErrorCode::AuthFailedOrKeyMetadataInvalid);
    assert_eq!(fx.assert_consistent(Workflow::ChangePassword, "wrong password"), EndState::Undone);

    for (workflow, point) in [
        (Workflow::ProtectDelete, "protect:before-retired"),
        (Workflow::ProtectDelete, "protect:before-cleaning"),
        (Workflow::RestoreDeletePackage, "removeProtection:before-deleting"),
        (Workflow::RestoreKeepPackage, "removeProtection:after-publishing"),
    ] {
        let fx = interrupted(workflow, point, Fault::Crash);
        let op = pending_op(&fx);
        for decision in [RecoveryDecision::Automatic, RecoveryDecision::RollForward] {
            let result = crate::recover(&fx.ctx, op, Some(&wrong()), decision, &mut NoProgress, &CancelToken::new());
            if let Err(error) = result {
                assert!(
                    matches!(error.code, ErrorCode::AuthFailedOrKeyMetadataInvalid | ErrorCode::RecoveryRequired),
                    "{workflow:?} {point} {decision:?}: {error}"
                );
                assert!(
                    error.code == ErrorCode::AuthFailedOrKeyMetadataInvalid
                        || !error.message.contains("doesn't match")
                            && !error.message.contains("does not match")
                            && !error.message.contains("changed"),
                    "{workflow:?} {point} {decision:?}: a wrong password read as damage: {error}"
                );
            } else {
                panic!("{workflow:?} {point} {decision:?}: recovery succeeded with a wrong password");
            }
        }
        fx.assert_no_loss(workflow, point);
        fx.recover_all(point);
        fx.assert_consistent(workflow, point);
    }

    let fx = interrupted(Workflow::ChangePassword, "changePassword:after-committed", Fault::Crash);
    let op = pending_op(&fx);
    let error = recover_password_change(
        &fx.ctx,
        op,
        &wrong(),
        &Secret::from_string("another wrong one".into()),
        &mut NoProgress,
        &CancelToken::new(),
    )
    .unwrap_err();
    assert_eq!(error.code, ErrorCode::AuthFailedOrKeyMetadataInvalid, "{error}");
    fx.recover_all("change password with wrong passwords");
    assert_eq!(fx.assert_consistent(Workflow::ChangePassword, "change password"), EndState::Done);
}

#[test]
fn a_half_written_maintenance_claim_doesnt_block_recovery() {
    let fx = interrupted(Workflow::ChangePassword, "changePassword:after-acquire", Fault::Crash);
    // The claim folder exists, but its record never reached storage.
    let item = lockwell_descriptor::load(&fx.launcher()).unwrap();
    let coordination = item.layout.coordination_dir.clone();
    fs::remove_file(coordination.join("claim").join("claim.json")).unwrap();
    assert!(matches!(
        lockwell_coordinator::inspect(&coordination).unwrap(),
        lockwell_coordinator::ClaimStatus::Incomplete
    ));

    // Nothing was changed yet, so recovery finishes and leaves the folder it can't prove is
    // its own.
    recover_with(&fx, RecoveryDecision::Automatic).unwrap();
    assert!(crate::list_pending(&fx.ctx).unwrap().operations.is_empty());
    // With no journal record left, the guided stale claim recovery can clear the folder.
    let local = crate::stale_claim::LocalUse::default();
    let report = crate::stale_claim::inspect_stale_claim(&fx.ctx, &fx.launcher(), &local).unwrap();
    let request =
        crate::stale_claim::ClearClaimRequest { launcher: fx.launcher(), observed: report.claim, confirmed: true };
    assert!(crate::stale_claim::clear_stale_claim(&fx.ctx, request, &local).unwrap().cleared);
    assert!(lockwell_coordinator::inspect(&coordination).unwrap().is_free());
}

#[test]
fn a_committed_password_change_recovers_with_the_passwords_swapped() {
    let fx = interrupted(Workflow::ChangePassword, "changePassword:after-committed", Fault::Crash);
    let op = pending_op(&fx);
    // The user types the new password as the current one and the old one as the new one.
    let outcome =
        recover_password_change(&fx.ctx, op, &new_password(), &old_password(), &mut NoProgress, &CancelToken::new())
            .unwrap();
    assert!(outcome.message.contains("entered as the current one is the new password"), "{}", outcome.message);
    assert!(crate::list_pending(&fx.ctx).unwrap().operations.is_empty());
    assert_eq!(fx.assert_consistent(Workflow::ChangePassword, "swapped passwords"), EndState::Done);
}

#[test]
fn protect_and_delete_original_survives_a_crash_at_every_point() {
    run_matrix(Workflow::ProtectDelete, Fault::Crash);
}

#[test]
fn protect_and_delete_original_survives_a_failure_at_every_point() {
    run_matrix(Workflow::ProtectDelete, Fault::Fail(ErrorCode::NetworkUnavailable));
}

#[test]
fn protect_and_keep_original_survives_a_crash_at_every_point() {
    run_matrix(Workflow::ProtectKeep, Fault::Crash);
}

#[test]
fn protect_and_keep_original_survives_a_failure_at_every_point() {
    run_matrix(Workflow::ProtectKeep, Fault::Fail(ErrorCode::NetworkUnavailable));
}

#[test]
fn change_password_survives_a_crash_at_every_point() {
    run_matrix(Workflow::ChangePassword, Fault::Crash);
}

#[test]
fn change_password_survives_a_failure_at_every_point() {
    run_matrix(Workflow::ChangePassword, Fault::Fail(ErrorCode::NetworkUnavailable));
}

#[test]
fn restore_keeping_the_package_survives_a_crash_at_every_point() {
    run_matrix(Workflow::RestoreKeepPackage, Fault::Crash);
}

#[test]
fn restore_keeping_the_package_survives_a_failure_at_every_point() {
    run_matrix(Workflow::RestoreKeepPackage, Fault::Fail(ErrorCode::NetworkUnavailable));
}

#[test]
fn restore_deleting_the_package_survives_a_crash_at_every_point() {
    run_matrix(Workflow::RestoreDeletePackage, Fault::Crash);
}

#[test]
fn restore_deleting_the_package_survives_a_failure_at_every_point() {
    run_matrix(Workflow::RestoreDeletePackage, Fault::Fail(ErrorCode::NetworkUnavailable));
}

#[test]
fn protect_file_and_delete_original_survives_a_crash_at_every_point() {
    run_matrix(Workflow::ProtectFileDelete, Fault::Crash);
}

#[test]
fn protect_file_and_delete_original_survives_a_failure_at_every_point() {
    run_matrix(Workflow::ProtectFileDelete, Fault::Fail(ErrorCode::NetworkUnavailable));
}

#[test]
fn protect_file_and_keep_original_survives_a_crash_at_every_point() {
    run_matrix(Workflow::ProtectFileKeep, Fault::Crash);
}

#[test]
fn protect_file_and_keep_original_survives_a_failure_at_every_point() {
    run_matrix(Workflow::ProtectFileKeep, Fault::Fail(ErrorCode::NetworkUnavailable));
}

#[test]
fn file_restore_keeping_the_package_survives_a_crash_at_every_point() {
    run_matrix(Workflow::RestoreFileKeepPackage, Fault::Crash);
}

#[test]
fn file_restore_keeping_the_package_survives_a_failure_at_every_point() {
    run_matrix(Workflow::RestoreFileKeepPackage, Fault::Fail(ErrorCode::NetworkUnavailable));
}

#[test]
fn file_restore_deleting_the_package_survives_a_crash_at_every_point() {
    run_matrix(Workflow::RestoreFileDeletePackage, Fault::Crash);
}

#[test]
fn file_restore_deleting_the_package_survives_a_failure_at_every_point() {
    run_matrix(Workflow::RestoreFileDeletePackage, Fault::Fail(ErrorCode::NetworkUnavailable));
}

/// Every claim and marker on the share, as text.
fn coordination_files(root: &Path) -> Vec<(PathBuf, String)> {
    let mut found = Vec::new();
    let mut pending = vec![root.to_path_buf()];
    while let Some(dir) = pending.pop() {
        for entry in fs::read_dir(&dir).unwrap() {
            let entry = entry.unwrap();
            let name = entry.file_name().into_string().unwrap();
            if entry.file_type().unwrap().is_dir() {
                pending.push(entry.path());
            } else if name == "txn.json" || name == "claim.json" {
                found.push((entry.path(), fs::read_to_string(entry.path()).unwrap()));
            }
        }
    }
    found
}

/// A protected file's name is kept inside its vault and in the local journal, never in a
/// claim or marker on the share, whatever point an operation stops at.
#[test]
fn a_protected_files_name_never_reaches_the_share_coordination() {
    for (workflow, point) in [
        (Workflow::ProtectFileDelete, "protect:after-copying"),
        (Workflow::ProtectFileDelete, "protect:after-promoted"),
        (Workflow::RestoreFileDeletePackage, "removeProtection:after-staging"),
        (Workflow::RestoreFileDeletePackage, "removeProtection:after-publish-file"),
        (Workflow::RestoreFileDeletePackage, "removeProtection:after-quarantining"),
    ] {
        let fx = interrupted(workflow, point, Fault::Crash);
        let files = coordination_files(&fx.share);
        assert!(!files.is_empty(), "{point}: an interrupted operation leaves its marker");
        for (path, text) in files {
            assert!(!text.contains("assport"), "{point}: {} names the file: {text}", path.display());
        }
        fx.recover_all(point);
        fx.assert_consistent(workflow, point);
    }
}

/// A file restore stopped between publishing the file and publishing its extra files:
/// recovery publishes the rest. If something took the extra-files name meanwhile, nothing is
/// replaced and both the verified staged copy and the package stay.
#[test]
fn a_file_restore_stopped_between_its_2_publishes() {
    let workflow = Workflow::RestoreFileKeepPackage;
    let fx = interrupted(workflow, "removeProtection:after-publish-file", Fault::Crash);
    assert!(fx.share.join(RESTORED_FILE).is_file());
    assert!(!fx.share.join(EXTRA_FILES).exists());
    // The outcome says where the other files went, so they aren't missed.
    let outcome = recover_with(&fx, RecoveryDecision::Automatic).unwrap();
    let extras = format!("Extra files from the unlocked folder are at {}", fx.share.join(EXTRA_FILES).display());
    assert!(outcome.message.contains(&extras), "{}", outcome.message);
    assert_eq!(fx.assert_consistent(workflow, "between publishes"), EndState::Done);

    let fx = interrupted(workflow, "removeProtection:after-publish-file", Fault::Crash);
    let taken = fx.share.join(EXTRA_FILES);
    fs::create_dir(&taken).unwrap();
    fs::write(taken.join("mine.txt"), b"someone else's").unwrap();
    for decision in [RecoveryDecision::Automatic, RecoveryDecision::RollForward] {
        assert_eq!(recover_with(&fx, decision).unwrap_err().code, ErrorCode::RecoveryRequired, "{decision:?}");
    }
    assert_eq!(fs::read(taken.join("mine.txt")).unwrap(), b"someone else's");
    let stage = only_entry(&fx.share, &format!("{RESTORED_FILE}{RESTORING_INFIX}"));
    assert_eq!(plain_tree(&stage.join("extra")).map(|tree| tree.len()), Some(3), "the verified copy is kept");
    assert!(fx.package_vault().is_some_and(|v| file_vault(&v, &old_password()) == Some(original_file(workflow))));
    // Once the name is free again, recovery finishes.
    fs::remove_dir_all(&taken).unwrap();
    fx.recover_all("name freed");
    assert_eq!(fx.assert_consistent(workflow, "name freed"), EndState::Done);
}

/// After a restored file was published, the user may already be editing it. Recovery never
/// deletes the package on the strength of a file that no longer matches, and finishes while
/// keeping the package.
#[test]
fn recovery_after_a_file_publish_tolerates_a_changed_file() {
    let workflow = Workflow::RestoreFileDeletePackage;
    let fx = interrupted(workflow, "removeProtection:before-published", Fault::Crash);
    let restored = fx.share.join(RESTORED_FILE);
    fs::write(&restored, b"changed after the restore").unwrap();
    assert!(recover_with(&fx, RecoveryDecision::RollForward).is_err());
    assert!(fx.package_vault().is_some_and(|v| file_vault(&v, &old_password()) == Some(original_file(workflow))));
    let outcome = recover_with(&fx, RecoveryDecision::Automatic).unwrap();
    assert_eq!(outcome.state, lockwell_core::ItemState::Unprotected);
    assert!(outcome.message.contains("changed after the restore"), "{}", outcome.message);
    assert_eq!(fs::read(&restored).unwrap(), b"changed after the restore");
    assert!(fx.ctx.journal.list().unwrap().is_empty());
    assert!(fx.package_vault().is_some(), "package kept");
}
