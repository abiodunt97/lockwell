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
                    skip_damaged: false,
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
                .filter(|n| n.contains("lockwell-") && n != lockwell_descriptor::MASTERKEY_SPARE_FILE)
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
/// it already gone), with a restored folder that still matches: it can't be put back, so
/// recovery without `--finish` says how to finish, and with it the rest is deleted, after
/// checking the restored folder again.
#[test]
fn interrupted_tombstone_removal_can_finish() {
    let fx = interrupted(Workflow::RestoreDeletePackage, "removeProtection:after-deleting", Fault::Crash);
    let tombstone = only_entry(&fx.data_root(), ".deleting-");
    fs::remove_dir_all(tombstone.join("coordination")).unwrap();
    let op = pending_op(&fx);
    let error = recover_with(&fx, RecoveryDecision::Automatic).unwrap_err();
    assert_eq!(error.code, ErrorCode::RecoveryRequired, "{error}");
    assert!(error.message.contains(&format!("lockwell recover {op} --finish --with-password")), "{error}");
    assert!(tombstone.join("vault").join("vault.cryptomator").is_file(), "nothing more was deleted");
    let done = recover_with(&fx, RecoveryDecision::RollForward).unwrap();
    assert_eq!(done.state, lockwell_core::ItemState::Unprotected);
    assert_eq!(fx.assert_consistent(Workflow::RestoreDeletePackage, "tombstone"), EndState::Done);
}

/// The same, but the restored folder changed in the meantime, or was moved away: the rest of
/// the encrypted copy is never deleted, and it can't be put back. Recovery, with or without
/// `--finish`, finishes the record, leaves what's left of the package as the deletion left
/// it and says so, and the launcher goes with the package. Before, both failed every time
/// and pointed to Cryptomator for a package whose key file may be gone (12-09 audit finding
/// 3). Rolling back is refused. What's gone: the coordination folder (what the deletion
/// removes first), the key file too, or part of the vault itself.
#[test]
fn interrupted_tombstone_removal_never_deletes_when_the_restore_changed() {
    for workflow in [Workflow::RestoreDeletePackage, Workflow::RestoreFileDeletePackage] {
        for (taken, change, decision) in [
            ("coordination", "changed", RecoveryDecision::Automatic),
            ("coordination", "changed", RecoveryDecision::RollForward),
            ("key file", "changed", RecoveryDecision::Automatic),
            ("vault", "changed", RecoveryDecision::RollForward),
            ("coordination", "moved", RecoveryDecision::Automatic),
        ] {
            let label = format!("{workflow:?}, {taken} gone, restore {change}, {decision:?}");
            let fx = interrupted(workflow, "removeProtection:after-deleting", Fault::Crash);
            let tombstone = only_entry(&fx.data_root(), ".deleting-");
            // As the deletion goes: the launcher, then the coordination folder, then the key
            // files, then the encrypted files. A launcher left behind goes with the package.
            if decision == RecoveryDecision::RollForward {
                fs::remove_file(fx.launcher()).unwrap();
            }
            match taken {
                "coordination" => fs::remove_dir_all(tombstone.join("coordination")).unwrap(),
                "key file" => {
                    fs::remove_dir_all(tombstone.join("coordination")).unwrap();
                    fs::remove_file(tombstone.join("vault").join(lockwell_engine_api::MASTERKEY_FILE)).unwrap();
                }
                _ => MockEngine::hide_items(&tombstone.join("vault"), 1),
            }
            let restored = fx.share.join(fx.restored_names()[0]);
            if change == "moved" {
                fs::rename(&restored, fx.share.join("Moved by the user")).unwrap();
            } else if fx.kind == ItemKind::Directory {
                fs::write(restored.join("zero.txt"), b"edited after the restore").unwrap();
            } else {
                fs::write(&restored, b"edited after the restore").unwrap();
            }
            let left_before = plain_tree(&tombstone);
            let op = pending_op(&fx);
            let back = recover_with(&fx, RecoveryDecision::RollBack).unwrap_err();
            assert_eq!(back.code, ErrorCode::RecoveryRequired, "{label}: {back}");

            let outcome = recover_with(&fx, decision).unwrap_or_else(|e| panic!("{label}: {e}"));
            assert_eq!(outcome.state, lockwell_core::ItemState::Unprotected, "{label}");
            let now = if change == "moved" {
                "is no longer at"
            } else {
                "changed since"
            };
            for text in [
                tombstone.display().to_string().as_str(),
                "checked against the encrypted package when its deletion began",
                "deleted nothing more",
                now,
            ] {
                assert!(outcome.message.contains(text), "{label}: no '{text}' in {}", outcome.message);
            }
            assert!(!outcome.message.contains("Cryptomator"), "{label}: {}", outcome.message);
            assert!(fx.ctx.journal.list().unwrap().is_empty(), "{label}: the record is finished");
            assert_eq!(plain_tree(&tombstone), left_before, "{label}: what's left of the package is untouched");
            assert!(!fx.launcher().exists(), "{label}");
            assert!(crate::recover(&fx.ctx, op, None, decision, &mut NoProgress, &CancelToken::new()).is_err());
        }
    }
}

/// At phase `deleting` with the package moved aside still whole (the deletion got as far as
/// the launcher, or not even that), recovery without `--finish` puts it back and keeps it, as
/// runbook section 5 says, also when the restored item still matches. It reads the package
/// with the password first: without one it asks for it and says nothing else, and with a
/// wrong one it says so. Nothing changes until then.
#[test]
fn a_whole_package_moved_aside_for_deletion_is_kept_without_finish() {
    for workflow in [Workflow::RestoreDeletePackage, Workflow::RestoreFileDeletePackage] {
        for launcher_removed in [false, true] {
            let label = format!("{workflow:?}, launcher removed: {launcher_removed}");
            let fx = interrupted(workflow, "removeProtection:after-deleting", Fault::Crash);
            if launcher_removed {
                fs::remove_file(fx.launcher()).unwrap();
            }
            let tombstone = only_entry(&fx.data_root(), ".deleting-");
            let op = pending_op(&fx);
            let run = |password: Option<&Secret>| {
                crate::recover(&fx.ctx, op, password, RecoveryDecision::Automatic, &mut NoProgress, &CancelToken::new())
            };
            let without = run(None).unwrap_err();
            assert_eq!(without.code, ErrorCode::RecoveryRequired, "{label}: {without}");
            assert!(without.message.contains("enter the vault password"), "{label}: {without}");
            assert!(!without.message.contains("Cryptomator"), "{label}: {without}");
            let wrong = run(Some(&Secret::from_string("not the folder password".into()))).unwrap_err();
            assert_eq!(wrong.code, ErrorCode::AuthFailedOrKeyMetadataInvalid, "{label}: {wrong}");
            assert!(wrong.message.contains("doesn't open"), "{label}: {wrong}");
            assert!(tombstone.join("vault").join("vault.cryptomator").is_file(), "{label}: nothing changed");
            assert_eq!(pending_op(&fx), op, "{label}");

            let outcome = run(Some(&old_password())).unwrap_or_else(|e| panic!("{label}: {e}"));
            assert!(outcome.message.contains("Encrypted package remains"), "{label}: {}", outcome.message);
            assert_eq!(fx.assert_consistent(workflow, &label), EndState::PackageKept, "{label}");
        }
    }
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
/// delete policy the cleanup deletes what still matches and keeps what changed, never
/// deleting it, and the conversion still finishes, so nothing is left blocking the folder.
/// The same goes for what's left of it after a cleanup that had started, and for a change the
/// scan refuses (a link). A changed file is kept whole.
#[test]
fn kept_original_may_change_before_recovery() {
    for (workflow, point, change, left) in [
        (Workflow::ProtectKeep, "protect:before-published", "edit", &[][..]),
        (Workflow::ProtectDelete, "protect:before-published", "edit", &["zero.txt"][..]),
        (Workflow::ProtectDelete, "protect:after-published", ".DS_Store", &[".DS_Store"][..]),
        (Workflow::ProtectDelete, "protect:after-cleaning", "edit", &["zero.txt"][..]),
        (Workflow::ProtectFileDelete, "protect:after-published", "edit", &[][..]),
        #[cfg(unix)]
        (Workflow::ProtectDelete, "protect:after-promoted", "link", &["a link"][..]),
    ] {
        let label = format!("{workflow:?} at {point}, {change}");
        let fx = interrupted(workflow, point, Fault::Crash);
        let retired = fx.retired_dirs().pop().unwrap();
        let changed = if fx.kind == ItemKind::File {
            retired.clone()
        } else {
            retired.join("zero.txt")
        };
        match change {
            "edit" => fs::write(&changed, b"edited after the crash").unwrap(),
            ".DS_Store" => fs::write(retired.join(".DS_Store"), b"Finder").unwrap(),
            #[cfg(unix)]
            "link" => std::os::unix::fs::symlink("nested", retired.join("a link")).unwrap(),
            _ => unreachable!(),
        }
        let outcome = recover_with(&fx, RecoveryDecision::Automatic).unwrap_or_else(|e| panic!("{label}: {e}"));
        assert!(fx.ctx.journal.list().unwrap().is_empty(), "{label}");
        assert!(retired.exists(), "{label}: the changed original is kept");
        if change == "edit" {
            assert_eq!(fs::read(&changed).unwrap(), b"edited after the crash", "{label}");
        }
        assert!(
            fx.package_vault().is_some_and(|v| fx.vault_content(&v, &old_password()) == fx.original(workflow)),
            "{label}: the protected copy holds the original as it was verified"
        );
        assert!(lockwell_coordinator::inspect(&fx.data_root().join(".conversion")).unwrap().is_free(), "{label}");
        if workflow != Workflow::ProtectKeep {
            assert_eq!(outcome.state, lockwell_core::ItemState::Locked, "{label}");
            assert!(outcome.message.contains("changed after Lockwell copied it"), "{label}: {}", outcome.message);
            assert!(outcome.message.contains(&retired.display().to_string()), "{label}: {}", outcome.message);
        }
        if workflow == Workflow::ProtectDelete {
            // Only what changed is left: everything that still matched went.
            assert_eq!(names_in(&retired), left, "{label}");
            for name in left {
                assert!(outcome.message.contains(&format!("'{name}'")), "{label}: {}", outcome.message);
            }
        }
    }
}

/// Names directly in `dir`, sorted.
fn names_in(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> =
        fs::read_dir(dir).unwrap().map(|e| e.unwrap().file_name().into_string().unwrap()).collect();
    names.sort();
    names
}

/// Writes into the retired original when the protect reaches `point`: Finder's `.DS_Store`
/// in a folder, or a program that still had the file open.
struct ChangeRetired {
    point: &'static str,
    share: PathBuf,
}

impl crate::context::FaultInjector for ChangeRetired {
    fn at(&self, point: &str) -> Option<Fault> {
        if point == self.point {
            let retired = fs::read_dir(&self.share)
                .unwrap()
                .map(|entry| entry.unwrap().path())
                .find(|path| path.file_name().unwrap().to_str().unwrap().contains(RETIRED_INFIX))
                .expect("a retired original");
            if retired.is_dir() {
                fs::write(retired.join(".DS_Store"), b"Finder").unwrap();
            } else {
                fs::write(&retired, b"written through a handle that was still open").unwrap();
            }
        }
        None
    }
}

/// A change to the retired original while the protect runs. Before the package is
/// committed, the protect rolls back by itself: the original goes back to its name with the
/// change, the verified encrypted copy is kept, and nothing is left that blocks the folder.
/// After it's committed, the protect finishes and keeps the changed original. Either way
/// nothing is deleted and protect runs again.
#[test]
fn a_change_to_the_retired_original_never_leaves_a_stuck_protect() {
    for workflow in [Workflow::ProtectDelete, Workflow::ProtectFileDelete] {
        // Changed right after it was retired, before its check.
        let label = format!("{workflow:?} before the commit");
        let mut fx = Fixture::new(workflow);
        fx.ctx.faults = Arc::new(ChangeRetired { point: "protect:after-retired", share: fx.share.clone() });
        let error = fx.run(workflow).unwrap_err();
        assert_eq!(error.code, ErrorCode::SourceChanged, "{label}: {error}");
        let stage = only_entry(&fx.data_root(), ".staging-");
        assert!(error.message.contains(&stage.display().to_string()), "{label}: {error}");
        assert!(fx.ctx.journal.list().unwrap().is_empty(), "{label}: rolled back");
        assert!(fx.retired_dirs().is_empty(), "{label}: the original is back at its name");
        assert!(!fx.launcher().exists(), "{label}");
        assert_eq!(fx.vault_content(&stage.join("vault"), &old_password()), fx.original(workflow), "{label}");
        if fx.kind == ItemKind::Directory {
            assert_eq!(fs::read(fx.source().join(".DS_Store")).unwrap(), b"Finder", "{label}");
            fs::remove_file(fx.source().join(".DS_Store")).unwrap();
        } else {
            assert_eq!(fs::read(fx.source()).unwrap(), b"written through a handle that was still open", "{label}");
            fs::write(fx.source(), PASSPORT).unwrap();
        }
        fx.ctx.faults = fx.faults.clone();
        fx.protect(OriginalPolicy::Delete).unwrap_or_else(|e| panic!("{label}: protecting again: {e}"));

        // Changed after the package was committed, before the cleanup.
        let label = format!("{workflow:?} after the commit");
        let mut fx = Fixture::new(workflow);
        fx.ctx.faults = Arc::new(ChangeRetired { point: "protect:after-published", share: fx.share.clone() });
        let outcome = match fx.kind {
            ItemKind::Directory => protect_folder(
                &fx.ctx,
                ProtectRequest {
                    source: fx.source(),
                    password: old_password(),
                    confirmation: old_password(),
                    original: OriginalPolicy::Delete,
                    display_stem: None,
                    acknowledged_quiescence: true,
                    reminder: None,
                },
                &mut NoProgress,
                &CancelToken::new(),
            ),
            ItemKind::File => protect_file(
                &fx.ctx,
                ProtectFileRequest {
                    source: fx.source(),
                    password: old_password(),
                    confirmation: old_password(),
                    original: OriginalPolicy::Delete,
                    display_stem: None,
                    acknowledged_quiescence: true,
                    reminder: None,
                },
                &mut NoProgress,
                &CancelToken::new(),
            ),
        }
        .unwrap_or_else(|e| panic!("{label}: {e}"));
        let retired = fx.retired_dirs().pop().unwrap_or_else(|| panic!("{label}: the changed original is kept"));
        let crate::protect::OriginalDisposition::Retained { path, changed: Some(changed) } = &outcome.original else {
            panic!("{label}: {:?}", outcome.original);
        };
        assert_eq!(*path, retired, "{label}");
        assert!(changed.contains("changed after Lockwell copied it"), "{label}: {changed}");
        // Audit 2026-12-15, finding 4: never advice to delete the newest version.
        assert!(changed.contains("only copy of your newest changes"), "{label}: {changed}");
        assert!(fx.ctx.journal.list().unwrap().is_empty(), "{label}");
        assert_eq!(fx.vault_content(&fx.package_vault().unwrap(), &old_password()), fx.original(workflow), "{label}");
        if fx.kind == ItemKind::Directory {
            // Finder's .DS_Store alone is kept. Everything that still matched was deleted.
            assert_eq!(names_in(&retired), [".DS_Store"], "{label}");
            assert!(changed.contains("'.DS_Store'"), "{label}: {changed}");
        } else {
            assert_eq!(fs::read(&retired).unwrap(), b"written through a handle that was still open", "{label}");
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

/// A pending protect whose folder was renamed: recovery says where it looked and how to go
/// on. `lockwell recover-claim <new path>` (the guided clear of the folder's protect claim,
/// which every protect there runs into) recognises the claim by its token and shows it
/// without changing anything. Once the user confirms, it points the operation at the new path
/// instead of clearing the claim, and says to recover it. Recovery then finishes there.
#[test]
fn a_pending_protect_follows_its_renamed_folder() {
    for (point, end) in [
        ("protect:after-copying", lockwell_core::ItemState::Unprotected),
        ("protect:after-published", lockwell_core::ItemState::Locked),
    ] {
        let fx = interrupted(Workflow::ProtectDelete, point, Fault::Crash);
        let op = pending_op(&fx);
        let renamed = fx.share.with_file_name("Renamed share");
        fs::rename(&fx.share, &renamed).unwrap();

        let error = recover_with(&fx, RecoveryDecision::Automatic).unwrap_err();
        assert_eq!(error.code, ErrorCode::RecoveryRequired, "{point}: {error}");
        assert!(error.message.contains("isn't there any more") && error.message.contains("recover-claim"), "{error}");
        // Inspecting changes nothing, and says which protect the claim belongs to.
        let report = crate::stale_claim::inspect_conversion_claim(&fx.ctx, &renamed).unwrap();
        assert_eq!(report.moved_protect, Some((op, fx.share.clone())), "{point}");
        assert_eq!(fx.ctx.journal.load(op).unwrap().parent, fx.share, "{point}: inspecting is read-only");
        // The confirmed clear points the operation here, and clears nothing.
        let request = crate::stale_claim::ClearConversionClaimRequest {
            folder: renamed.clone(),
            observed: report.claim,
            confirmed: true,
        };
        let error = crate::stale_claim::clear_stale_conversion_claim(&fx.ctx, request).unwrap_err();
        assert_eq!(error.code, ErrorCode::RecoveryRequired, "{point}: {error}");
        assert!(error.message.contains("renamed or moved"), "{point}: {error}");
        assert_eq!(fx.ctx.journal.load(op).unwrap().parent, renamed, "{point}");
        let conversion = renamed.join(RESERVED_DATA_DIR).join(".conversion");
        assert!(!lockwell_coordinator::inspect(&conversion).unwrap().is_free(), "{point}: the claim stays");

        let outcome = recover_with(&fx, RecoveryDecision::Automatic).unwrap_or_else(|e| panic!("{point}: {e}"));
        assert_eq!(outcome.state, end, "{point}");
        assert!(fx.ctx.journal.list().unwrap().is_empty(), "{point}");
        assert!(lockwell_coordinator::inspect(&conversion).unwrap().is_free(), "{point}: the claim was released");
        if end == lockwell_core::ItemState::Locked {
            assert!(lockwell_descriptor::load(&renamed.join(LAUNCHER)).is_ok(), "{point}");
        } else {
            assert_eq!(plain_tree(&renamed.join(SOURCE)), Some(original_tree()), "{point}");
        }
    }
}

/// A folder that holds a pending protect's claim may be a copy of the protect's folder (a
/// backup carries the claim too), and on macOS and Linux a share that isn't mounted reads as
/// "not found". So the operation is pointed at a new folder only when nothing is left at the
/// recorded path, the folder that held it can be reached, and both are on the same disk.
/// Otherwise inspecting and the confirmed clear both refuse, say why, and change nothing.
#[test]
fn a_pending_protect_is_never_pointed_at_a_copy_of_its_folder() {
    let check = |fx: &Fixture, op: lockwell_core::OperationId, folder: &Path, why: &str, recorded: &Path| {
        let error = crate::stale_claim::inspect_conversion_claim(&fx.ctx, folder).unwrap_err();
        assert_eq!(error.code, ErrorCode::RecoveryRequired, "{why}: {error}");
        assert!(error.message.contains(why), "{why}: {error}");
        let request = crate::stale_claim::ClearConversionClaimRequest {
            folder: folder.to_path_buf(),
            observed: lockwell_coordinator::inspect(&folder.join(RESERVED_DATA_DIR).join(".conversion")).unwrap(),
            confirmed: true,
        };
        let error = crate::stale_claim::clear_stale_conversion_claim(&fx.ctx, request).unwrap_err();
        assert!(error.message.contains(why), "{why}: {error}");
        assert_eq!(fx.ctx.journal.load(op).unwrap().parent, recorded, "{why}: nothing changed");
        assert!(!lockwell_coordinator::inspect(&folder.join(RESERVED_DATA_DIR).join(".conversion")).unwrap().is_free());
    };
    // A copy of the folder: the old path still holds the same claim.
    let fx = interrupted(Workflow::ProtectDelete, "protect:after-copying", Fault::Crash);
    let op = pending_op(&fx);
    let copy = fx.share.with_file_name("Copy of share");
    let claim = fx.data_root().join(".conversion").join("claim");
    fs::create_dir_all(copy.join(RESERVED_DATA_DIR).join(".conversion").join("claim")).unwrap();
    for entry in fs::read_dir(&claim).unwrap() {
        let entry = entry.unwrap();
        fs::copy(entry.path(), copy.join(RESERVED_DATA_DIR).join(".conversion").join("claim").join(entry.file_name()))
            .unwrap();
    }
    check(&fx, op, &copy, "something is still at", &fx.share);

    // The share isn't mounted: the recorded path and the folder above it are gone.
    let fx = interrupted(Workflow::ProtectDelete, "protect:after-copying", Fault::Crash);
    let op = pending_op(&fx);
    let unmounted = fx.share.with_file_name("Unmounted").join("share");
    let mut record = fx.ctx.journal.load(op).unwrap();
    record.parent = unmounted.clone();
    fx.ctx.journal.update(&mut record).unwrap();
    check(&fx, op, &fx.share, "can't be reached", &unmounted);

    // The original was on another disk.
    let fx = interrupted(Workflow::ProtectDelete, "protect:after-published", Fault::Crash);
    let op = pending_op(&fx);
    let moved = fx.share.with_file_name("Moved share");
    fs::rename(&fx.share, &moved).unwrap();
    let mut record = fx.ctx.journal.load(op).unwrap();
    let (volume, index) = record.original_file_id.expect("journaled before the original was retired");
    record.original_file_id = Some((volume ^ 1, index));
    fx.ctx.journal.update(&mut record).unwrap();
    check(&fx, op, &moved, "isn't on the same disk", &fx.share);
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

/// The original's file ID alone never makes recovery call what's at the source name the
/// original: ext4 and XFS give a freed inode number to the next new file at once. Here the
/// user deleted the retired original after checking the encrypted copy (the runbook allows
/// it) and made something new at the source name, or renamed the original back and changed
/// it. Recovery doesn't keep the conversion's package as a leftover beside "the original".
/// It verifies the vault with the password, finishes the protect and leaves the new
/// contents alone.
#[test]
fn recovery_never_calls_new_contents_with_the_originals_file_id_the_original() {
    for workflow in [Workflow::ProtectDelete, Workflow::ProtectFileDelete] {
        for (point, how) in [
            ("protect:after-promoted", "deleted and replaced"),
            ("protect:after-published", "deleted and replaced"),
            ("protect:after-published", "renamed back and changed"),
        ] {
            let label = format!("{workflow:?} at {point}, {how}");
            let fx = interrupted(workflow, point, Fault::Crash);
            let op = pending_op(&fx);
            let recorded = fx.ctx.journal.load(op).unwrap().original_file_id;
            let retired = fx.retired_dirs().pop().unwrap();
            let source = fx.source();
            if how == "deleted and replaced" {
                if fx.kind == ItemKind::Directory {
                    fs::remove_dir_all(&retired).unwrap();
                    fs::create_dir(&source).unwrap();
                } else {
                    fs::remove_file(&retired).unwrap();
                }
            } else {
                fs::rename(&retired, &source).unwrap();
            }
            let new_file = if fx.kind == ItemKind::Directory {
                source.join("new.txt")
            } else {
                source.clone()
            };
            fs::write(&new_file, b"new data, not the original").unwrap();
            let current = lockwell_storage::fsx::lstat(&source).unwrap().file_id;
            // On ext4 the freed inode comes back at once. Elsewhere only a rename keeps it.
            println!("{label}: the source has the original's file ID: {}", current == recorded);

            let unchecked =
                crate::recover(&fx.ctx, op, None, RecoveryDecision::Automatic, &mut NoProgress, &CancelToken::new());
            assert_eq!(unchecked.unwrap_err().code, ErrorCode::RecoveryRequired, "{label}: the vault is checked first");
            let outcome = recover_with(&fx, RecoveryDecision::Automatic).unwrap_or_else(|e| panic!("{label}: {e}"));
            assert_eq!(outcome.state, lockwell_core::ItemState::Locked, "{label}");
            assert!(outcome.message.contains("separate unencrypted data"), "{label}: {}", outcome.message);
            assert!(!outcome.message.contains("Original"), "{label}: {}", outcome.message);
            assert_eq!(fs::read(&new_file).unwrap(), b"new data, not the original", "{label}");
            assert!(fx.ctx.journal.list().unwrap().is_empty(), "{label}");
            let vault = fx.package_vault().unwrap_or_else(|| panic!("{label}: the launcher resolves"));
            assert_eq!(fx.vault_content(&vault, &old_password()), fx.original(workflow), "{label}");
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

        // The rollback finishes, and the verified staging copy is kept, so the edit never
        // costs the original as it was verified, and nothing is left blocking the folder.
        let outcome = recover_with(&fx, RecoveryDecision::Automatic).unwrap();
        assert_eq!(outcome.state, lockwell_core::ItemState::Unprotected);
        let stage = only_entry(&fx.data_root(), ".staging-");
        assert!(outcome.message.contains(&stage.display().to_string()), "{}", outcome.message);
        assert_eq!(fs::read(edited).unwrap(), b"edited original");
        assert_eq!(fx.vault_content(&stage.join("vault"), &old_password()), fx.original(workflow));
        assert!(fx.ctx.journal.list().unwrap().is_empty());
        assert!(lockwell_coordinator::inspect(&fx.data_root().join(".conversion")).unwrap().is_free());
    }
}

/// A crash right after the original was retired, and then a change to it (Finder's
/// `.DS_Store`). Recovery needs no password to roll back: renaming the original back deletes
/// nothing. The verified copy is kept because the original no longer matches it.
#[test]
fn a_changed_retired_original_is_renamed_back_without_a_password() {
    let fx = interrupted(Workflow::ProtectDelete, "protect:after-retired", Fault::Crash);
    let retired = fx.retired_dirs().pop().unwrap();
    fs::write(retired.join(".DS_Store"), b"Finder").unwrap();
    let op = pending_op(&fx);
    let outcome =
        crate::recover(&fx.ctx, op, None, RecoveryDecision::Automatic, &mut NoProgress, &CancelToken::new()).unwrap();
    assert_eq!(outcome.state, lockwell_core::ItemState::Unprotected);
    assert!(outcome.message.contains("It changed during the protect"), "{}", outcome.message);
    assert_eq!(fs::read(fx.source().join(".DS_Store")).unwrap(), b"Finder");
    assert!(fx.retired_dirs().is_empty());
    let stage = only_entry(&fx.data_root(), ".staging-");
    assert_eq!(vault_tree(&stage.join("vault"), &old_password()), Some(original_tree()));
    assert!(fx.ctx.journal.list().unwrap().is_empty());

    // Unchanged, it goes back without a password too, and the staging copy is removed.
    let fx = interrupted(Workflow::ProtectDelete, "protect:after-retired", Fault::Crash);
    let op = pending_op(&fx);
    crate::recover(&fx.ctx, op, None, RecoveryDecision::Automatic, &mut NoProgress, &CancelToken::new()).unwrap();
    assert_eq!(fx.assert_consistent(Workflow::ProtectDelete, "unchanged"), EndState::Undone);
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
/// the vault with the password, finishes as Locked and never touches what's at the original
/// name. It says that's an unencrypted copy that may be incomplete only when it's proven to
/// be what's left of the original: its file ID and its contents. Otherwise it says the
/// contents may be separate unencrypted data, as for something put at the original name
/// after the cleanup finished (phase `complete`).
#[test]
fn recovery_finishes_around_a_partly_deleted_original_renamed_back() {
    for workflow in [Workflow::ProtectDelete, Workflow::ProtectFileDelete] {
        for (point, user_changed) in
            [("protect:after-cleaning", false), ("protect:after-cleaning", true), ("protect:after-complete", true)]
        {
            let label = format!("{workflow:?} at {point}, changed by the user: {user_changed}");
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
            let changed = if fx.kind == ItemKind::Directory {
                source.join("nested").join("content.txt")
            } else {
                source.clone()
            };
            if user_changed {
                if fx.kind == ItemKind::Directory {
                    fs::create_dir_all(changed.parent().unwrap()).unwrap();
                }
                fs::write(&changed, b"changed by the user").unwrap();
            }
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
            let what = if user_changed {
                "separate unencrypted data"
            } else {
                "may be incomplete because cleanup had started"
            };
            for text in [source_text.as_str(), what, "Lockwell left"] {
                assert!(outcome.message.contains(text), "{label}: no '{text}' in {}", outcome.message);
            }
            assert!(!outcome.message.contains("you can delete"), "{label}: {}", outcome.message);
            if user_changed {
                assert_eq!(
                    fs::read(&changed).unwrap(),
                    b"changed by the user",
                    "{label}: the user's copy is untouched"
                );
            } else {
                assert!(changed.is_file(), "{label}: the user's copy is untouched");
            }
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
            skip_damaged: false,
        },
        &mut NoProgress,
        &CancelToken::new(),
    );
    assert_eq!(restore.unwrap_err().code, ErrorCode::AuthFailedOrKeyMetadataInvalid);
    assert_eq!(fx.assert_consistent(Workflow::ChangePassword, "wrong password"), EndState::Undone);

    // A protect stopped before its package was committed (`protect:before-retired`, for
    // example) rolls back without reading the vault: renaming the original back deletes
    // nothing, and the journaled digest proves it before the staging copy goes. So a password
    // isn't used there at all. Nor is it when a package moved aside for deletion is put back
    // before the deletion started (`removeProtection:before-deleting`, Automatic).
    let both = [RecoveryDecision::Automatic, RecoveryDecision::RollForward];
    for (workflow, point, decisions) in [
        (Workflow::ProtectDelete, "protect:before-cleaning", &both[..]),
        (Workflow::RestoreDeletePackage, "removeProtection:before-deleting", &both[1..]),
        (Workflow::RestoreKeepPackage, "removeProtection:after-publishing", &both[..]),
    ] {
        let fx = interrupted(workflow, point, Fault::Crash);
        let op = pending_op(&fx);
        for &decision in decisions {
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
    // With no journal record left, the guided stale claim recovery can clear the folder once
    // it's old enough.
    backdate(&coordination.join("claim"));
    let local = crate::stale_claim::LocalUse::default();
    let report = crate::stale_claim::inspect_stale_claim(&fx.ctx, &fx.launcher(), &local).unwrap();
    let request = crate::stale_claim::ClearClaimRequest {
        launcher: fx.launcher(),
        observed: report.claim,
        confirmed: true,
        abandoned: None,
    };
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

/// Run a password change that asks for a new reminder and crashes at `point`.
fn interrupted_change(point: &str) -> (Fixture, lockwell_core::OperationId, PathBuf) {
    let fx = Fixture::new(Workflow::ChangePassword);
    fx.setup(Workflow::ChangePassword);
    fx.faults.inject(point, Fault::Crash);
    let crashed = change_password(
        &fx.ctx,
        ChangePasswordRequest {
            launcher: fx.launcher(),
            old: old_password(),
            new: new_password(),
            confirmation: new_password(),
            reminder: Some("the new hint".into()),
        },
        &mut NoProgress,
        &CancelToken::new(),
    );
    assert!(is_injected_crash(&crashed.unwrap_err()), "{point}");
    let op = pending_op(&fx);
    let vault = fx.package_vault().unwrap();
    (fx, op, vault)
}

fn reminder_of(fx: &Fixture) -> Option<String> {
    crate::reminder::item_reminder(&fx.launcher()).unwrap()
}

/// The 2 passwords entered the other way round, before the commit replaced the live key
/// file (the staged file is still there, with or without the backup the commit writes
/// first). The live key file accepts the one entered as new, but the change didn't happen:
/// recovery says so, keeps the old reminder and rolls the change back. Deciding from the
/// passwords alone said "The new password is active" while the old one still opened the item.
#[test]
fn swapped_passwords_before_the_commit_never_report_a_change() {
    for backup_written in [false, true] {
        let label = format!("backup written: {backup_written}");
        let (fx, op, vault) = interrupted_change("changePassword:after-committing");
        let live = vault.join(lockwell_engine_api::MASTERKEY_FILE);
        if backup_written {
            fs::copy(&live, vault.join(lockwell_engine_api::rewrap_backup_name(op))).unwrap();
        }
        let outcome = recover_password_change(
            &fx.ctx,
            op,
            &new_password(),
            &old_password(),
            &mut NoProgress,
            &CancelToken::new(),
        )
        .unwrap_or_else(|e| panic!("{label}: {e}"));
        assert!(outcome.message.contains("didn't happen"), "{label}: {}", outcome.message);
        assert!(!outcome.message.contains("new password is active"), "{label}: {}", outcome.message);
        assert_eq!(reminder_of(&fx).as_deref(), Some("synthetic reminder"), "{label}: the old reminder stays");
        assert_eq!(fx.assert_consistent(Workflow::ChangePassword, &label), EndState::Undone, "{label}");
    }
}

/// The reverse: the change was committed and its finish had already removed the backup, so
/// no key file of it is left. Recovery with the passwords swapped records the change as
/// finished and applies its reminder, instead of recording it as rolled back.
#[test]
fn swapped_passwords_after_the_finish_record_the_change() {
    let (fx, op, _) = interrupted_change("changePassword:before-complete");
    let outcome =
        recover_password_change(&fx.ctx, op, &new_password(), &old_password(), &mut NoProgress, &CancelToken::new())
            .unwrap();
    assert!(outcome.message.contains("entered as the current one is the new password"), "{}", outcome.message);
    assert_eq!(reminder_of(&fx).as_deref(), Some("the new hint"));
    assert_eq!(fx.assert_consistent(Workflow::ChangePassword, "after the finish"), EndState::Done);
}

/// A replace that isn't crash-safe (FAT, exFAT, some SMB servers) can stop with no live key
/// file. Recovery puts the right one back, decided from the files: the backup when the
/// replace didn't finish (the change is rolled back), the staged file when it's the only one
/// left (the change is finished). It never deletes the only working key file.
#[test]
fn a_password_change_that_left_no_live_key_file_is_recovered() {
    for (left, end) in
        [("staged and backup", EndState::Undone), ("backup only", EndState::Undone), ("staged only", EndState::Done)]
    {
        let (fx, op, vault) = interrupted_change("changePassword:after-committing");
        let live = vault.join(lockwell_engine_api::MASTERKEY_FILE);
        let staged = vault.join(lockwell_engine_api::rewrap_staged_name(op));
        if left != "staged only" {
            fs::copy(&live, vault.join(lockwell_engine_api::rewrap_backup_name(op))).unwrap();
        }
        if left == "backup only" {
            fs::remove_file(&staged).unwrap();
        }
        fs::remove_file(&live).unwrap();
        let before: Vec<Vec<u8>> = fs::read_dir(&vault)
            .unwrap()
            .map(|e| e.unwrap().path())
            .filter(|p| p.file_name().unwrap().to_str().unwrap().starts_with("masterkey.cryptomator.lockwell-"))
            .map(|p| fs::read(p).unwrap())
            .collect();
        assert!(!before.is_empty(), "{left}");

        // The way a user runs it: the current password first, both when it asks for them.
        let first = recover_with(&fx, RecoveryDecision::Automatic);
        if end == EndState::Done {
            assert_eq!(first.unwrap_err().code, ErrorCode::RecoveryRequired, "{left}: both passwords are needed");
            assert!(!live.exists(), "{left}: nothing changes without them");
            assert!(staged.is_file(), "{left}: the only key file is kept");
            let outcome = recover_password_change(
                &fx.ctx,
                op,
                &old_password(),
                &new_password(),
                &mut NoProgress,
                &CancelToken::new(),
            )
            .unwrap_or_else(|e| panic!("{left}: {e}"));
            assert!(outcome.message.contains("new password is active"), "{left}: {}", outcome.message);
        } else {
            let outcome = first.unwrap_or_else(|e| panic!("{left}: {e}"));
            assert!(outcome.message.contains("original password is still active"), "{left}: {}", outcome.message);
        }
        assert!(before.contains(&fs::read(&live).unwrap()), "{left}: the live key file is one of the change's");
        assert_eq!(fx.assert_consistent(Workflow::ChangePassword, left), end, "{left}");
    }
}

/// [`ChangeRetired`] at `protect:after-published`, with every point passed on to `inner`, so
/// scripted faults and the points seen work as usual.
struct ChangeThen {
    change: ChangeRetired,
    inner: Arc<ScriptedFaults>,
}

impl crate::context::FaultInjector for ChangeThen {
    fn at(&self, point: &str) -> Option<Fault> {
        self.change.at(point);
        self.inner.at(point)
    }
}

/// A protect whose fixture changes the retired original right after the commit.
fn changed_after_commit(workflow: Workflow) -> Fixture {
    let mut fx = Fixture::new(workflow);
    let change = ChangeRetired { point: "protect:after-published", share: fx.share.clone() };
    fx.ctx.faults = Arc::new(ChangeThen { change, inner: fx.faults.clone() });
    fx
}

/// The original changed after the package was committed (Finder's `.DS_Store` in a folder, a
/// program that still had the file open), and the protect was interrupted at every later
/// point, by a crash or a failure. Recovery finishes every time: what still matched is
/// deleted, the change is kept at the retired name and never deleted, and nothing of the
/// operation is left. Before, once the protect had journaled `complete`, every recovery
/// failed with `DESTINATION_EXISTS` (12-09 audit finding 2).
fn run_changed_original_matrix(workflow: Workflow, fault: Fault) {
    let points = {
        let fx = changed_after_commit(workflow);
        fx.run(workflow).unwrap_or_else(|e| panic!("{workflow:?} without faults: {e}"));
        let seen = fx.faults.seen();
        let from = seen.iter().position(|point| point == "protect:after-published").expect("the commit");
        let mut counts: BTreeMap<String, usize> = BTreeMap::new();
        let numbered: Vec<(String, usize)> = seen
            .iter()
            .map(|point| {
                let n = counts.entry(point.clone()).or_default();
                *n += 1;
                (point.clone(), *n)
            })
            .collect();
        numbered[from..].to_vec()
    };
    assert!(points.iter().any(|(point, _)| point == "protect:after-complete"), "{points:?}");
    let mut failures = Vec::new();
    for (point, occurrence) in &points {
        let run = std::panic::catch_unwind(|| {
            let label = format!("{workflow:?} changed after the commit, {fault:?} at {point} #{occurrence}");
            let fx = changed_after_commit(workflow);
            fx.faults.inject_nth(point, *occurrence, fault);
            let error = fx.run(workflow).expect_err(&label);
            assert!(fx.faults.fired(), "{label}: the fault point was never reached");
            match fault {
                Fault::Crash => assert!(is_injected_crash(&error), "{label}: {error}"),
                Fault::Fail(_) => assert!(
                    matches!(
                        error.code,
                        ErrorCode::RecoveryRequired
                            | ErrorCode::WriteOutcomeUnknown
                            | ErrorCode::PlaintextCleanupIncomplete
                    ),
                    "{label}: unexpected {error}"
                ),
            }
            fx.assert_no_loss(workflow, &label);
            fx.recover_all(&label);
            let vault = fx.package_vault().unwrap_or_else(|| panic!("{label}: the launcher resolves"));
            assert_eq!(fx.vault_content(&vault, &old_password()), fx.original(workflow), "{label}");
            assert!(!fx.source().exists(), "{label}");
            let retired = fx.retired_dirs().pop().unwrap_or_else(|| panic!("{label}: the change is kept"));
            if fx.kind == ItemKind::Directory {
                assert_eq!(names_in(&retired), [".DS_Store"], "{label}: only the change is left");
            } else {
                assert_eq!(fs::read(&retired).unwrap(), b"written through a handle that was still open", "{label}");
            }
            assert_eq!(fx.assert_data_root_clean(&label).len(), 1, "{label}: one package, no leftovers");
            let mut want = vec![LAUNCHER_FILE.to_string(), NEIGHBOUR.into(), RESERVED_DATA_DIR.into()];
            if fx.kind == ItemKind::Directory {
                want[0] = LAUNCHER.into();
            }
            want.push(retired.file_name().unwrap().to_str().unwrap().to_string());
            want.sort();
            assert_eq!(fx.share_names(), want, "{label}: parent folder");
        });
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

#[test]
fn a_changed_original_survives_a_crash_at_every_point_after_the_commit() {
    for workflow in [Workflow::ProtectDelete, Workflow::ProtectFileDelete] {
        run_changed_original_matrix(workflow, Fault::Crash);
    }
}

#[test]
fn a_changed_original_survives_a_failure_at_every_point_after_the_commit() {
    for workflow in [Workflow::ProtectDelete, Workflow::ProtectFileDelete] {
        run_changed_original_matrix(workflow, Fault::Fail(ErrorCode::NetworkUnavailable));
    }
}

/// A protect that kept a changed original and stopped after it journaled `complete`, from a
/// build that didn't journal why it kept it: recovery still finishes, leaves what's at the
/// retired name alone and says it may be unencrypted.
#[test]
fn a_complete_protect_from_an_older_build_finishes_around_what_it_kept() {
    for workflow in [Workflow::ProtectDelete, Workflow::ProtectFileDelete] {
        let fx = changed_after_commit(workflow);
        fx.faults.inject("protect:after-complete", Fault::Crash);
        assert!(is_injected_crash(&fx.run(workflow).unwrap_err()), "{workflow:?}");
        let op = pending_op(&fx);
        let mut record = fx.ctx.journal.load(op).unwrap();
        assert_eq!(record.original_kept, Some(true), "{workflow:?}: journaled with `complete`");
        record.original_kept = None;
        fx.ctx.journal.update(&mut record).unwrap();
        let retired = fx.retired_dirs().pop().unwrap();
        let outcome =
            crate::recover(&fx.ctx, op, None, RecoveryDecision::Automatic, &mut NoProgress, &CancelToken::new())
                .unwrap_or_else(|e| panic!("{workflow:?}: {e}"));
        assert_eq!(outcome.state, lockwell_core::ItemState::Locked, "{workflow:?}");
        assert!(outcome.message.contains(&retired.display().to_string()), "{workflow:?}: {}", outcome.message);
        assert!(outcome.message.contains("left it alone"), "{workflow:?}: {}", outcome.message);
        assert!(retired.exists(), "{workflow:?}");
        assert!(fx.ctx.journal.list().unwrap().is_empty(), "{workflow:?}");
        assert!(lockwell_coordinator::inspect(&fx.data_root().join(".conversion")).unwrap().is_free());
    }
}

/// A file in the retired original that can't be read (a permission problem, an I/O error on a
/// share) isn't called a change: it's kept, and the message says it couldn't be read.
/// Everything that still matched is deleted.
#[cfg(unix)]
#[test]
fn an_unreadable_file_in_the_original_is_kept_and_named() {
    use std::os::unix::fs::PermissionsExt;
    let fx = interrupted(Workflow::ProtectDelete, "protect:after-published", Fault::Crash);
    let retired = fx.retired_dirs().pop().unwrap();
    let locked = retired.join("nested").join("content.txt");
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).unwrap();
    if fs::File::open(&locked).is_ok() {
        println!("SKIPPED: this account reads files without permission (root)");
        return;
    }
    let outcome = recover_with(&fx, RecoveryDecision::Automatic);
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o644)).unwrap();
    let outcome = outcome.unwrap();
    assert_eq!(outcome.state, lockwell_core::ItemState::Locked);
    assert!(outcome.message.contains("couldn't read 'nested/content.txt'"), "{}", outcome.message);
    assert!(!outcome.message.contains("changed after"), "{}", outcome.message);
    assert_eq!(names_in(&retired), ["nested"]);
    assert_eq!(names_in(&retired.join("nested")), ["content.txt"]);
    assert!(fx.ctx.journal.list().unwrap().is_empty());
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
