//! End-to-end tests of the Rust engine client against the real Java worker
//! (`docs/engine-worker-protocol.md`).
//!
//! The tests run when `LOCKWELL_WORKER_JAR` names the built worker jar and `LOCKWELL_JAVA`
//! names a Java 25 launcher. Without both, each test prints why it skipped and passes, unless
//! `LOCKWELL_REQUIRE_WORKER=1`, which turns every skip into a failure.
//!
//! `LOCKWELL_EXPECT_MOUNT=1` says a supported local mount provider is installed. With it,
//! `mount_reads_writes_and_refuses_unmount_while_a_file_is_open` really mounts a synthetic
//! test vault, at a drive letter picked the way `lockwell_platform` picks them (Windows) or
//! at a new private folder, and always unmounts it again. Without it the tests expect `hello`
//! to report no mount capability and `mount` to fail with `DEPENDENCY_MISSING`.
//!
//! `mount_with_a_content_root_shows_only_the_content_folder` mounts a protected file's vault
//! with `content` as the mount root the same way, also only with `LOCKWELL_EXPECT_MOUNT=1`.
//!
//! `measurements_single_run` prints timings and the worker's peak memory. Run it alone with
//! `--nocapture` so other tests don't skew the numbers.

use std::collections::BTreeMap;
use std::fs;
use std::io::{BufReader, BufWriter, Read, Write};
use std::panic::{self, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, ExitStatus, Stdio};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, UNIX_EPOCH};

use lockwell_core::layout::ENGINE_CRYPTOMATOR_V8;
use lockwell_core::{
    AccessMode, CancelToken, ErrorCode, LwResult, NoProgress, OperationId, Progress, ProgressPhase, Secret,
};
use lockwell_engine_api::protocol::{
    AuthenticateResult, EmptyResult, Event, HelloResult, InitializeResult, MountResult, RequestOp, SecretStr,
};
use lockwell_engine_api::{
    ClientState, ClientTimings, CloseReport, FILE_CONTENT_DIR, ITEM_METADATA_PATH, KeyFileState, MASTERKEY_FILE,
    MountTarget, ProtocolClient, RewrapStatus, TreeEntry, TreeEntryKind, TreeSummary, UnmountOutcome,
    VAULT_CONFIG_FILE, VaultEngine, VaultHandle, WorkerConfig, WorkerEngine, rewrap_backup_name, rewrap_staged_name,
};
use sha2::{Digest, Sha256};
use unicode_normalization::{UnicodeNormalization, is_nfc};

const ENV_REQUIRE: &str = "LOCKWELL_REQUIRE_WORKER";
const ENV_EXPECT_MOUNT: &str = "LOCKWELL_EXPECT_MOUNT";
const MIB: usize = 1024 * 1024;
const BIG_FILE_BYTES: usize = 3 * MIB;

// ---------------------------------------------------------------- setup

fn flag(name: &str) -> bool {
    std::env::var(name).is_ok_and(|v| v == "1")
}

/// A private temporary directory plus the real worker's launcher and jar.
struct Real {
    tmp: tempfile::TempDir,
    java: PathBuf,
    jar: PathBuf,
}

/// `None`, after printing why, when the worker isn't configured. Panics instead when
/// `LOCKWELL_REQUIRE_WORKER=1`, or when a variable is set but doesn't name a file.
fn real(test: &str) -> Option<Real> {
    let get = |name: &str| std::env::var_os(name).filter(|v| !v.is_empty()).map(PathBuf::from);
    let (Some(java), Some(jar)) = (get(WorkerConfig::ENV_JAVA), get(WorkerConfig::ENV_WORKER_JAR)) else {
        let why = format!(
            "{test}: skipped because {} and {} aren't both set",
            WorkerConfig::ENV_WORKER_JAR,
            WorkerConfig::ENV_JAVA
        );
        assert!(!flag(ENV_REQUIRE), "{why}, and {ENV_REQUIRE}=1 doesn't allow skipping");
        eprintln!("{why}");
        return None;
    };
    assert!(java.is_absolute() && java.is_file(), "{} doesn't name a Java launcher", WorkerConfig::ENV_JAVA);
    assert!(jar.is_absolute() && jar.is_file(), "{} doesn't name the worker jar", WorkerConfig::ENV_WORKER_JAR);
    Some(Real { tmp: tempfile::tempdir().unwrap(), java, jar })
}

impl Real {
    fn path(&self, rel: &str) -> PathBuf {
        self.tmp.path().join(rel)
    }

    fn config(&self) -> WorkerConfig {
        WorkerConfig::new(&self.java, &self.jar, self.path("errors"))
    }

    fn spawn(&self) -> WorkerEngine {
        WorkerEngine::spawn(&self.config()).expect("the real worker starts and answers hello")
    }
}

fn pw(s: &str) -> Secret {
    Secret::from_string(s.to_string())
}

fn no_events(_: Event) -> LwResult<()> {
    Ok(())
}

fn wait_exit(child: &mut Child, limit: Duration) -> Option<ExitStatus> {
    let deadline = Instant::now() + limit;
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            return Some(status);
        }
        if Instant::now() >= deadline {
            return None;
        }
        thread::sleep(Duration::from_millis(20));
    }
}

/// Kills a process by ID with the platform's own tool, started with an argument array.
fn kill_process(pid: u32) {
    #[cfg(windows)]
    let mut cmd = {
        let mut c = Command::new("taskkill");
        c.args(["/F", "/PID"]).arg(pid.to_string());
        c
    };
    #[cfg(not(windows))]
    let mut cmd = {
        let mut c = Command::new("kill");
        c.arg("-9").arg(pid.to_string());
        c
    };
    let status = cmd.stdout(Stdio::null()).stderr(Stdio::null()).status().expect("the kill tool runs");
    assert!(status.success(), "killing the worker failed");
}

/// A directory link: a junction made with `cmd /c mklink /J` on Windows (no administrator
/// rights needed), a symbolic link elsewhere.
fn make_dir_link(link: &Path, target: &Path) {
    #[cfg(windows)]
    {
        let out = Command::new("cmd").arg("/C").arg("mklink").arg("/J").arg(link).arg(target).output().unwrap();
        assert!(out.status.success(), "mklink /J failed: {}", String::from_utf8_lossy(&out.stderr));
    }
    #[cfg(not(windows))]
    std::os::unix::fs::symlink(target, link).unwrap();
}

// ---------------------------------------------------------------- trees and inventories

/// Deterministic bytes that don't repeat inside a file (xorshift64).
fn pattern(len: usize, seed: u64) -> Vec<u8> {
    let mut x = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
    let mut out = Vec::with_capacity(len + 8);
    while out.len() < len {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        out.extend_from_slice(&x.to_le_bytes());
    }
    out.truncate(len);
    out
}

fn sha256_file(path: &Path) -> [u8; 32] {
    let mut file = fs::File::open(path).unwrap();
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; MIB];
    loop {
        let n = file.read(&mut buf).unwrap();
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&hasher.finalize());
    out
}

fn mtime_ms(meta: &fs::Metadata) -> i64 {
    let since = meta.modified().unwrap().duration_since(UNIX_EPOCH).unwrap();
    i64::try_from(since.as_millis()).unwrap()
}

/// One item found on disk by [`inventory`].
#[derive(Debug, Clone)]
struct Item {
    kind: TreeEntryKind,
    size: u64,
    sha256: Option<[u8; 32]>,
    mtime_ms: i64,
    native: PathBuf,
}

/// Every item under `root`, keyed by its NFC relative path with `/` separators, with hashes
/// computed here, independently of the worker.
fn inventory(root: &Path) -> BTreeMap<String, Item> {
    let mut out = BTreeMap::new();
    let mut stack = vec![(root.to_path_buf(), String::new())];
    while let Some((dir, prefix)) = stack.pop() {
        for entry in fs::read_dir(&dir).unwrap() {
            let entry = entry.unwrap();
            let name: String = entry.file_name().into_string().expect("test names are Unicode").nfc().collect();
            let rel = if prefix.is_empty() {
                name
            } else {
                format!("{prefix}/{name}")
            };
            let native = entry.path();
            let meta = fs::symlink_metadata(&native).unwrap();
            assert!(!meta.file_type().is_symlink(), "unexpected link in a test tree");
            let item = if meta.is_dir() {
                stack.push((native.clone(), rel.clone()));
                Item { kind: TreeEntryKind::Dir, size: 0, sha256: None, mtime_ms: mtime_ms(&meta), native }
            } else {
                let sha256 = Some(sha256_file(&native));
                Item { kind: TreeEntryKind::File, size: meta.len(), sha256, mtime_ms: mtime_ms(&meta), native }
            };
            assert!(out.insert(rel, item).is_none(), "two names in a test tree have the same NFC form");
        }
    }
    out
}

fn count(inv: &BTreeMap<String, Item>, kind: TreeEntryKind) -> u64 {
    inv.values().filter(|i| i.kind == kind).count() as u64
}

fn total_bytes(inv: &BTreeMap<String, Item>) -> u64 {
    inv.values().map(|i| i.size).sum()
}

/// Empty folder, empty file, nested folders, a 3 MiB file, NFD names, spaces and emoji.
fn build_sample_tree(root: &Path) {
    let dir = |rel: &str| fs::create_dir_all(root.join(rel)).unwrap();
    let file = |rel: &str, data: &[u8]| fs::write(root.join(rel), data).unwrap();
    dir("Empty folder");
    file("empty.txt", b"");
    dir("Finance/2024/Q1");
    dir("Finance/2024/empty sub folder");
    file("Finance/2024/Q1/report.pdf", b"%PDF-1.7 synthetic report");
    file("Finance/2024/notes with  two spaces.txt", "Gr\u{fc}\u{df}e aus K\u{f6}ln\n".as_bytes());
    file("big file.bin", &pattern(BIG_FILE_BYTES, 7));
    // Decomposed (NFD) names, as macOS writes them.
    dir("Cafe\u{301} menu");
    file("Cafe\u{301} menu/cre\u{300}me bru\u{302}le\u{301}e.txt", b"dessert");
    file("A\u{308}rger.txt", &pattern(4097, 11));
    file(" leading space.txt", b"lead");
    dir("\u{1f4c1} Fotos");
    file("\u{1f4c1} Fotos/\u{1f642} smile.txt", b"emoji names");
}

const SAMPLE_FILES: u64 = 8;
const SAMPLE_DIRS: u64 = 7;

/// `count` small files spread over 20 folders.
fn many_files(root: &Path, count: usize, size: usize) {
    for i in 0..count {
        let dir = root.join(format!("d{:02}", i % 20));
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join(format!("f{i:05}.bin")), pattern(size, i as u64 + 1)).unwrap();
    }
}

fn by_path(entries: &[TreeEntry]) -> BTreeMap<String, TreeEntry> {
    let map: BTreeMap<String, TreeEntry> = entries.iter().map(|e| (e.path.clone(), e.clone())).collect();
    assert_eq!(map.len(), entries.len(), "the worker reported a path twice");
    map
}

/// The worker's entries describe exactly the items in `expected`: same paths (NFC), kinds,
/// sizes, modification times and SHA-256 of the file bytes.
fn assert_entries_match(expected: &BTreeMap<String, Item>, entries: &[TreeEntry], what: &str) {
    let got = by_path(entries);
    assert_eq!(expected.keys().collect::<Vec<_>>(), got.keys().collect::<Vec<_>>(), "{what}: paths");
    for (path, item) in expected {
        let e = &got[path];
        assert_eq!(e.kind, item.kind, "{what}: kind of {path}");
        assert_eq!(e.size, item.size, "{what}: size of {path}");
        assert_eq!(e.sha256, item.sha256, "{what}: SHA-256 of {path}");
        assert_eq!(e.mtime_ms, Some(item.mtime_ms), "{what}: modification time of {path}");
    }
}

/// Same paths, kinds, sizes, hashes and modification times on disk.
fn assert_same_tree(expected: &BTreeMap<String, Item>, got: &BTreeMap<String, Item>, what: &str) {
    assert_eq!(expected.keys().collect::<Vec<_>>(), got.keys().collect::<Vec<_>>(), "{what}: paths");
    for (path, a) in expected {
        let b = &got[path];
        assert_eq!((a.kind, a.size, a.sha256), (b.kind, b.size, b.sha256), "{what}: content of {path}");
        assert_eq!(a.mtime_ms, b.mtime_ms, "{what}: modification time of {path}");
    }
}

/// Every file under `dir`, keyed by its native relative path.
fn snapshot(dir: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    let mut out = BTreeMap::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        for entry in fs::read_dir(&d).unwrap() {
            let path = entry.unwrap().path();
            if fs::symlink_metadata(&path).unwrap().is_dir() {
                stack.push(path);
            } else {
                out.insert(path.strip_prefix(dir).unwrap().to_path_buf(), fs::read(&path).unwrap());
            }
        }
    }
    out
}

fn names_in(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> =
        fs::read_dir(dir).unwrap().map(|e| e.unwrap().file_name().into_string().unwrap()).collect();
    names.sort();
    names
}

fn import(engine: &mut dyn VaultEngine, h: &VaultHandle, source: &Path) -> (LwResult<TreeSummary>, Vec<TreeEntry>) {
    let mut entries = Vec::new();
    let r = engine.import_tree(h, source, &mut |e| entries.push(e), &mut NoProgress, &CancelToken::new());
    (r, entries)
}

fn list(engine: &mut dyn VaultEngine, h: &VaultHandle, hashes: bool) -> Vec<TreeEntry> {
    let mut entries = Vec::new();
    engine.list_tree(h, hashes, &mut |e| entries.push(e), &mut NoProgress, &CancelToken::new()).unwrap();
    entries
}

fn export(engine: &mut dyn VaultEngine, h: &VaultHandle, dest: &Path) -> LwResult<TreeSummary> {
    engine.export_tree(h, dest, &mut |_| {}, &mut NoProgress, &CancelToken::new())
}

/// True when `dir` holds 2 entries. APFS treats 2 names that differ only in Unicode form as
/// 1 name, so writing both leaves 1 file and there's no collision to refuse.
fn holds_both_forms(dir: &Path) -> bool {
    let both = fs::read_dir(dir).unwrap().count() == 2;
    if !both {
        println!("SKIPPED Unicode collision part: this file system stores both forms as 1 name");
    }
    both
}

/// The error code of a call that must fail.
fn code<T>(result: LwResult<T>) -> ErrorCode {
    match result {
        Ok(_) => panic!("the call succeeded but must fail"),
        Err(e) => e.code,
    }
}

/// Behaviour both engines must share. The real worker and `MockEngine` must give the same
/// result for every case here, so higher layers tested against the mock see what the worker
/// does. `root` is an empty private folder.
fn conformance(engine: &mut dyn VaultEngine, root: &Path) {
    let a = pw("conformance password one");
    let b = pw("conformance password two");
    let c = pw("conformance password three");
    let vault = root.join("vault");

    // Passwords outside the structural limits never reach the engine.
    for bad in [String::new(), "a".repeat(1025), "nul\0inside".to_string()] {
        assert_eq!(code(engine.initialize(&vault, &pw(&bad))), ErrorCode::Internal);
    }
    assert!(!vault.exists());

    let id = engine.initialize(&vault, &a).unwrap();
    assert_eq!(code(engine.initialize(&vault, &a)), ErrorCode::DestinationExists);
    assert_eq!(code(engine.initialize(&root.join("no-parent").join("v"), &a)), ErrorCode::InvalidSelection);
    assert_eq!(code(engine.initialize(Path::new("relative"), &a)), ErrorCode::PathUnsafe);
    let dotted = root.join("x").join("..").join("dotted");
    assert_eq!(code(engine.initialize(&dotted, &a)), ErrorCode::PathUnsafe);
    if cfg!(windows) {
        // What std::fs::canonicalize returns on Windows.
        let verbatim = PathBuf::from(format!(r"\\?\{}", root.join("verbatim").display()));
        assert_eq!(code(engine.initialize(&verbatim, &a)), ErrorCode::PathUnsafe);
        assert!(!root.join("verbatim").exists());
    }
    assert!(!root.join("dotted").exists());
    assert_eq!(code(engine.authenticate(&vault, &b)), ErrorCode::AuthFailedOrKeyMetadataInvalid);
    assert_eq!(code(engine.authenticate(&root.join("missing"), &a)), ErrorCode::PayloadMissing);
    assert_eq!(code(engine.authenticate(Path::new("relative"), &a)), ErrorCode::PathUnsafe);
    let nfc_vault = root.join("nfc-vault");
    engine.initialize(&nfc_vault, &pw("caf\u{e9} cr\u{e8}me")).unwrap();
    let h = engine.authenticate(&nfc_vault, &pw(&"caf\u{e9} cr\u{e8}me".nfd().collect::<String>())).unwrap();
    engine.close(h).unwrap();

    let h = engine.authenticate(&vault, &a).unwrap();
    assert_eq!(h.engine_vault_id(), id);
    assert_eq!(code(engine.authenticate(&vault, &a)), ErrorCode::ItemBusy);

    // Source root rules.
    let source = root.join("source");
    build_sample_tree(&source);
    let file = root.join("file.txt");
    fs::write(&file, b"x").unwrap();
    let root_link = root.join("root-link");
    make_dir_link(&root_link, &source);
    assert_eq!(code(import(engine, &h, &root.join("no-source")).0), ErrorCode::InvalidSelection);
    assert_eq!(code(import(engine, &h, &file).0), ErrorCode::InvalidSelection);
    assert_eq!(code(import(engine, &h, &root_link).0), ErrorCode::PathUnsafe);
    assert_eq!(code(import(engine, &h, Path::new("relative")).0), ErrorCode::PathUnsafe);

    // Import, list and export.
    let expected = inventory(&source);
    let (result, imported) = import(engine, &h, &source);
    let summary = result.unwrap();
    assert_eq!((summary.files, summary.dirs, summary.bytes), (SAMPLE_FILES, SAMPLE_DIRS, total_bytes(&expected)));
    assert_entries_match(&expected, &imported, "conformance import");
    assert_eq!(code(import(engine, &h, &source).0), ErrorCode::DestinationExists);
    assert_eq!(by_path(&list(engine, &h, true)), by_path(&imported));
    let existing = root.join("existing");
    fs::create_dir(&existing).unwrap();
    assert_eq!(code(export(engine, &h, &existing)), ErrorCode::DestinationExists);
    assert_eq!(code(export(engine, &h, &root.join("no-parent").join("out"))), ErrorCode::InvalidSelection);
    assert_eq!(code(export(engine, &h, Path::new("relative"))), ErrorCode::PathUnsafe);
    let restored = root.join("restored");
    export(engine, &h, &restored).unwrap();
    assert_same_tree(&expected, &inventory(&restored), "conformance export");
    assert_eq!(engine.unmount(&h).unwrap(), CloseReport::Clean, "unmount of a handle that isn't mounted");
    if !engine.hello().unwrap().capabilities.mount {
        let target = MountTarget::Directory(root.join("mnt"));
        assert_eq!(code(engine.mount(&h, &target, AccessMode::ReadWrite, "Personal")), ErrorCode::DependencyMissing);
    }
    engine.close(h).unwrap();

    // A link inside the source, or two names that differ only in Unicode form, stop an import.
    let outside = root.join("outside");
    fs::create_dir(&outside).unwrap();
    let with_link = root.join("with-link");
    fs::create_dir(&with_link).unwrap();
    fs::write(with_link.join("a.txt"), b"a").unwrap();
    make_dir_link(&with_link.join("link"), &outside);
    let clash = root.join("clash");
    fs::create_dir(&clash).unwrap();
    fs::write(clash.join("caf\u{e9}.txt"), b"nfc").unwrap();
    fs::write(clash.join("cafe\u{301}.txt"), b"nfd").unwrap();
    let mut bad_sources = vec![("v-link", &with_link)];
    if holds_both_forms(&clash) {
        bad_sources.push(("v-clash", &clash));
    }
    for (name, bad_source) in bad_sources {
        let v = root.join(name);
        engine.initialize(&v, &a).unwrap();
        let h = engine.authenticate(&v, &a).unwrap();
        assert_eq!(code(import(engine, &h, bad_source).0), ErrorCode::PathUnsafe, "{name}");
        engine.close(h).unwrap();
    }

    // DEL (U+007F) and C1 controls (U+0080 to U+009F) are valid portable names: only
    // characters below U+0020 are refused. They import, list and export like any other name.
    let odd = root.join("odd-names");
    fs::create_dir(&odd).unwrap();
    fs::write(odd.join("del\u{7f}.txt"), b"del").unwrap();
    fs::create_dir(odd.join("nel\u{85}dir")).unwrap();
    fs::write(odd.join("nel\u{85}dir").join("c1\u{9f}.txt"), b"c1").unwrap();
    let odd_expected = inventory(&odd);
    let v = root.join("v-odd");
    engine.initialize(&v, &a).unwrap();
    let h = engine.authenticate(&v, &a).unwrap();
    let (result, odd_imported) = import(engine, &h, &odd);
    let summary = result.expect("names with DEL and C1 characters import");
    assert_eq!((summary.files, summary.dirs), (2, 1));
    assert_entries_match(&odd_expected, &odd_imported, "import of DEL and C1 names");
    assert_eq!(by_path(&list(engine, &h, true)), by_path(&odd_imported));
    let odd_restored = root.join("odd-restored");
    export(engine, &h, &odd_restored).unwrap();
    assert_same_tree(&odd_expected, &inventory(&odd_restored), "export of DEL and C1 names");
    engine.close(h).unwrap();

    // Password change: stage, commit (retry included), finish, abort.
    let op = OperationId::new_random();
    let staged = vault.join(rewrap_staged_name(op));
    assert_eq!(code(engine.rewrap_stage(&vault, op, &b, &c)), ErrorCode::AuthFailedOrKeyMetadataInvalid);
    assert!(!staged.exists());
    engine.rewrap_stage(&vault, op, &a, &b).unwrap();
    assert_eq!(code(engine.rewrap_stage(&vault, op, &a, &b)), ErrorCode::DestinationExists);
    // What recovery decides from: the change's own key files against the live one. Before
    // the commit, a finish with the passwords the other way round is refused and deletes
    // nothing, although the live file accepts the one given as new.
    let before = RewrapStatus { live: true, staged: KeyFileState::Differs, backup: KeyFileState::Missing };
    assert_eq!(engine.rewrap_status(&vault, op).unwrap(), before);
    assert_eq!(code(engine.rewrap_finish(&vault, op, &a, &b)), ErrorCode::RecoveryRequired);
    assert!(staged.is_file(), "a refused finish deletes nothing");
    assert_eq!(code(engine.rewrap_commit(&vault, op, &c)), ErrorCode::AuthFailedOrKeyMetadataInvalid);
    engine.rewrap_commit(&vault, op, &b).unwrap();
    let after = RewrapStatus { live: true, staged: KeyFileState::Missing, backup: KeyFileState::Differs };
    assert_eq!(engine.rewrap_status(&vault, op).unwrap(), after);
    engine.rewrap_commit(&vault, op, &b).unwrap();
    // The commit moved the staged file, so none is left. An abort must still not report
    // success: the old password no longer opens the vault, and the backup shows it.
    assert!(!staged.exists());
    let live_after_commit = fs::read(vault.join(MASTERKEY_FILE)).unwrap();
    assert_eq!(code(engine.rewrap_abort(&vault, op)), ErrorCode::RecoveryRequired);
    assert_eq!(fs::read(vault.join(MASTERKEY_FILE)).unwrap(), live_after_commit);
    assert!(vault.join(rewrap_backup_name(op)).is_file(), "abort never deletes the backup");
    assert_eq!(code(engine.rewrap_finish(&vault, op, &a, &b)), ErrorCode::AuthFailedOrKeyMetadataInvalid);
    assert!(engine.rewrap_finish(&vault, op, &b, &a).unwrap());
    engine.rewrap_abort(&vault, op).unwrap();
    assert_eq!(code(engine.rewrap_commit(&vault, OperationId::new_random(), &b)), ErrorCode::RecoveryRequired);

    // An old password that still works is VERIFICATION_FAILED, never `false`.
    let same = OperationId::new_random();
    engine.rewrap_stage(&vault, same, &b, &b).unwrap();
    engine.rewrap_commit(&vault, same, &b).unwrap();
    assert_eq!(code(engine.rewrap_finish(&vault, same, &b, &b)), ErrorCode::VerificationFailed);

    // A backup that differs from the live key file stops abort and commit, and keeps the
    // staged file.
    let odd = OperationId::new_random();
    engine.rewrap_stage(&vault, odd, &b, &c).unwrap();
    fs::write(vault.join(rewrap_backup_name(odd)), b"not the live key file").unwrap();
    assert_eq!(code(engine.rewrap_abort(&vault, odd)), ErrorCode::RecoveryRequired);
    assert_eq!(code(engine.rewrap_commit(&vault, odd, &c)), ErrorCode::RecoveryRequired);
    assert!(vault.join(rewrap_staged_name(odd)).is_file());

    // The vault still opens with the committed password and holds the same files.
    let h = engine.authenticate(&vault, &b).unwrap();
    assert_eq!(by_path(&list(engine, &h, true)), by_path(&imported));
    engine.close(h).unwrap();
}

// ---------------------------------------------------------------- tests

#[cfg(feature = "mock")]
#[test]
fn engine_conformance_mock() {
    let tmp = tempfile::tempdir().unwrap();
    let mut engine = lockwell_engine_api::MockEngine::new();
    conformance(&mut engine, tmp.path());
}

#[test]
fn engine_conformance_real_worker() {
    let Some(r) = real("engine_conformance_real_worker") else { return };
    let root = r.path("conformance");
    fs::create_dir(&root).unwrap();
    let mut engine = r.spawn();
    conformance(&mut engine, &root);
    Box::new(engine).shutdown().unwrap();
}

#[test]
fn spawn_hello_initialize_and_authenticate() {
    let Some(r) = real("spawn_hello_initialize_and_authenticate") else { return };
    let mut engine = r.spawn();
    let info = engine.info().clone();
    assert_eq!(info.protocol_version, 1);
    assert_eq!(info.engine, ENGINE_CRYPTOMATOR_V8);
    assert!(info.engine_version.starts_with("cryptofs "), "engine version {}", info.engine_version);
    assert!(info.runtime_version.starts_with("25"), "Java version {}", info.runtime_version);
    let caps = &info.capabilities;
    assert!(caps.initialize && caps.authenticate && caps.import_tree && caps.list_tree && caps.export_tree);
    assert!(caps.rewrap);
    assert_eq!(caps.mount, !caps.mount_providers.is_empty());
    assert_eq!(
        caps.mount,
        flag(ENV_EXPECT_MOUNT),
        "mount capability (set {ENV_EXPECT_MOUNT}=1 if a provider is installed)"
    );
    assert_eq!(engine.hello().unwrap(), info);
    assert!(r.path("errors").is_dir(), "the crash file folder is created");

    let vault = r.path("vault");
    let password = pw("correct horse battery staple");
    let id = engine.initialize(&vault, &password).unwrap();
    assert!(vault.join(MASTERKEY_FILE).is_file());
    assert!(vault.join(VAULT_CONFIG_FILE).is_file());
    assert!(vault.join("d").is_dir());
    assert_eq!(engine.initialize(&vault, &password).unwrap_err().code, ErrorCode::DestinationExists);
    assert_eq!(
        engine.initialize(&r.path("no-parent").join("vault"), &password).unwrap_err().code,
        ErrorCode::InvalidSelection
    );

    // Wrong password: an error, no handle, and nothing stays open in the worker.
    let err = engine.authenticate(&vault, &pw("correct horse battery stapler")).unwrap_err();
    assert_eq!(err.code, ErrorCode::AuthFailedOrKeyMetadataInvalid);
    assert!(!err.message.contains("stapler"), "the error never repeats the password");
    assert_eq!(engine.client_state(), ClientState::Ready);

    let h = engine.authenticate(&vault, &password).unwrap();
    assert_eq!(h.engine_vault_id(), id);
    // One worker opens a vault path only once.
    assert_eq!(engine.authenticate(&vault, &password).unwrap_err().code, ErrorCode::ItemBusy);
    engine.close(h).unwrap();
    let h = engine.authenticate(&vault, &password).unwrap();
    assert_eq!(h.engine_vault_id(), id);
    engine.close(h).unwrap();

    assert_eq!(engine.authenticate(&r.path("missing"), &password).unwrap_err().code, ErrorCode::PayloadMissing);
    assert_eq!(engine.authenticate(Path::new("relative"), &password).unwrap_err().code, ErrorCode::PathUnsafe);

    // A second worker reads the same vault ID. Its handles don't work with the first engine.
    let mut second = r.spawn();
    let h2 = second.authenticate(&vault, &password).unwrap();
    assert_eq!(h2.engine_vault_id(), id);
    let err = engine.list_tree(&h2, false, &mut |_| {}, &mut NoProgress, &CancelToken::new()).unwrap_err();
    assert_eq!(err.code, ErrorCode::Internal);
    second.close(h2).unwrap();
    Box::new(second).shutdown().unwrap();
    Box::new(engine).shutdown().unwrap();
}

/// The engine's spare copy of the key file (protocol section 4.3).
const SPARE_KEY_FILE: &str = "masterkey.cryptomator.lockwell-spare";

/// Audit 2026-12-15, finding 8: losing or damaging the key file alone never locks an item.
#[test]
fn a_lost_or_damaged_key_file_comes_back_from_its_spare() {
    let Some(r) = real("a_lost_or_damaged_key_file_comes_back_from_its_spare") else { return };
    let mut engine = r.spawn();
    let vault = r.path("vault");
    let password = pw("correct horse battery staple");
    engine.initialize(&vault, &password).unwrap();
    let live = vault.join(MASTERKEY_FILE);
    let good = fs::read(&live).unwrap();
    for damage in ["missing", "empty", "cut off"] {
        match damage {
            "missing" => fs::remove_file(&live).unwrap(),
            "empty" => fs::write(&live, b"").unwrap(),
            _ => fs::write(&live, &good[..good.len() / 2]).unwrap(),
        }
        // A wrong password changes nothing.
        assert_eq!(
            engine.authenticate(&vault, &pw("not the password")).unwrap_err().code,
            ErrorCode::AuthFailedOrKeyMetadataInvalid,
            "{damage}"
        );
        assert_ne!(fs::read(&live).ok().as_ref(), Some(&good), "{damage}");
        let h = engine.authenticate(&vault, &password).unwrap();
        assert!(h.key_file_restored(), "{damage}");
        engine.close(h).unwrap();
        assert_eq!(fs::read(&live).unwrap(), good, "{damage}");
        let h = engine.authenticate(&vault, &password).unwrap();
        assert!(!h.key_file_restored(), "{damage}: told once");
        engine.close(h).unwrap();
    }
    Box::new(engine).shutdown().unwrap();
}

/// Audit 2026-12-15, finding 7: a damaged file is named, and the rest can still be read.
#[test]
fn damage_is_named_and_the_rest_is_exported() {
    let Some(r) = real("damage_is_named_and_the_rest_is_exported") else { return };
    let source = r.path("Papers");
    fs::create_dir_all(&source).unwrap();
    fs::write(source.join("good.txt"), pattern(5_000, 1)).unwrap();
    fs::write(source.join("bad.bin"), pattern(70_000, 2)).unwrap();
    let mut engine = r.spawn();
    let vault = r.path("vault");
    let password = pw("correct horse battery staple");
    engine.initialize(&vault, &password).unwrap();
    let h = engine.authenticate(&vault, &password).unwrap();
    import(&mut engine, &h, &source).0.unwrap();
    engine.close(h).unwrap();
    // The larger encrypted file is the 70,000 byte one. Flip 1 bit in the middle of it.
    let (file, mut bytes) = snapshot(&vault.join("d")).into_iter().max_by_key(|(_, bytes)| bytes.len()).unwrap();
    let middle = bytes.len() / 2;
    bytes[middle] ^= 1;
    fs::write(vault.join("d").join(file), bytes).unwrap();

    let h = engine.authenticate(&vault, &password).unwrap();
    let cancel = CancelToken::new();
    let error = engine.list_tree(&h, true, &mut |_| {}, &mut NoProgress, &cancel).unwrap_err();
    assert_eq!(error.code, ErrorCode::VerificationFailed, "{error}");
    assert_eq!(error.entry().unwrap().as_str(), "bad.bin");

    let (mut entries, mut damaged) = (Vec::new(), Vec::new());
    let summary = engine
        .list_readable(&h, &mut |e| entries.push(e), &mut |path| damaged.push(path), &mut NoProgress, &cancel)
        .unwrap();
    assert_eq!((summary.files, summary.bytes, damaged.as_slice()), (1, 5_000, &["bad.bin".to_string()][..]));
    assert_eq!(entries.iter().map(|e| e.path.as_str()).collect::<Vec<_>>(), ["good.txt"]);

    let dest = r.path("restored");
    let mut left_out = Vec::new();
    engine.export_readable(&h, &dest, &mut |_| {}, &mut |path| left_out.push(path), &mut NoProgress, &cancel).unwrap();
    assert_eq!((left_out, names_in(&dest)), (damaged, vec!["good.txt".to_string()]));
    engine.close(h).unwrap();
    Box::new(engine).shutdown().unwrap();
}

#[test]
fn import_list_export_round_trip() {
    let Some(r) = real("import_list_export_round_trip") else { return };
    let source = r.path("Personal");
    build_sample_tree(&source);
    let expected = inventory(&source);
    assert_eq!(
        (count(&expected, TreeEntryKind::File), count(&expected, TreeEntryKind::Dir)),
        (SAMPLE_FILES, SAMPLE_DIRS)
    );
    assert!(expected.contains_key("Caf\u{e9} menu/cr\u{e8}me br\u{fb}l\u{e9}e.txt"), "NFD names are keyed as NFC");

    let mut engine = r.spawn();
    let vault = r.path("vault");
    let password = pw("correct horse battery staple");
    let id = engine.initialize(&vault, &password).unwrap();
    let cancel = CancelToken::new();

    let h = engine.authenticate(&vault, &password).unwrap();
    assert_eq!(h.engine_vault_id(), id);
    let mut imported = Vec::new();
    let mut progress = Vec::new();
    let summary = engine
        .import_tree(&h, &source, &mut |e| imported.push(e), &mut |p: Progress| progress.push(p), &cancel)
        .unwrap();
    assert_entries_match(&expected, &imported, "importTree");
    assert_eq!((summary.files, summary.dirs, summary.bytes), (SAMPLE_FILES, SAMPLE_DIRS, total_bytes(&expected)));
    assert!(!progress.is_empty(), "the import reports progress");
    assert!(progress.iter().all(|p| p.phase == ProgressPhase::Encrypting));
    // An import needs an empty vault.
    assert_eq!(import(&mut engine, &h, &source).0.unwrap_err().code, ErrorCode::DestinationExists);
    engine.close(h).unwrap();

    // Reopen: the listing with hashes is identical to what the import reported.
    let h = engine.authenticate(&vault, &password).unwrap();
    let listed = list(&mut engine, &h, true);
    assert_eq!(by_path(&listed), by_path(&imported), "listTree after reopening");
    assert_entries_match(&expected, &listed, "listTree");
    for e in list(&mut engine, &h, false) {
        assert!(e.sha256.is_none(), "no hashes unless asked");
        assert_eq!(e.size, expected[&e.path].size);
    }

    // Export to a new folder and compare every file byte for byte.
    let restored = r.path("Restored");
    let mut exported = Vec::new();
    engine.export_tree(&h, &restored, &mut |e| exported.push(e), &mut NoProgress, &cancel).unwrap();
    assert_entries_match(&expected, &exported, "exportTree");
    let restored_items = inventory(&restored);
    assert_same_tree(&expected, &restored_items, "exported tree");
    for (path, item) in &expected {
        let got = &restored_items[path];
        let name = got.native.file_name().unwrap().to_str().unwrap();
        assert!(is_nfc(name), "exported names are NFC on disk: {path}");
        if item.kind == TreeEntryKind::File {
            assert!(fs::read(&item.native).unwrap() == fs::read(&got.native).unwrap(), "{path} differs");
        }
    }

    // Export never writes into an existing folder or creates a missing parent.
    let existing = r.path("Existing");
    fs::create_dir(&existing).unwrap();
    fs::write(existing.join("keep.txt"), b"keep").unwrap();
    let err = engine.export_tree(&h, &existing, &mut |_| {}, &mut NoProgress, &cancel).unwrap_err();
    assert_eq!(err.code, ErrorCode::DestinationExists);
    assert_eq!(names_in(&existing), vec!["keep.txt".to_string()]);
    assert_eq!(fs::read(existing.join("keep.txt")).unwrap(), b"keep");
    let orphan = r.path("missing").join("Restored");
    let err = engine.export_tree(&h, &orphan, &mut |_| {}, &mut NoProgress, &cancel).unwrap_err();
    assert_eq!(err.code, ErrorCode::InvalidSelection);
    assert!(!r.path("missing").exists());
    let err = engine.export_tree(&h, Path::new("relative"), &mut |_| {}, &mut NoProgress, &cancel).unwrap_err();
    assert_eq!(err.code, ErrorCode::PathUnsafe);
    assert_eq!(engine.client_state(), ClientState::Ready);
    engine.close(h).unwrap();

    // Nothing in the source changed.
    assert_same_tree(&expected, &inventory(&source), "source after the round trip");
    Box::new(engine).shutdown().unwrap();
}

#[test]
fn links_in_the_source_are_refused() {
    let Some(r) = real("links_in_the_source_are_refused") else { return };
    let outside = r.path("outside");
    fs::create_dir(&outside).unwrap();
    fs::write(outside.join("keep.txt"), b"must stay untouched").unwrap();
    fs::create_dir(outside.join("sub")).unwrap();
    fs::write(outside.join("sub").join("deep.txt"), b"deep").unwrap();
    let outside_before = inventory(&outside);

    let source = r.path("source");
    fs::create_dir(&source).unwrap();
    fs::write(source.join("a.txt"), b"a").unwrap();
    let link = source.join("link");
    make_dir_link(&link, &outside);

    let mut engine = r.spawn();
    let password = pw("link test password");
    let vault = r.path("vault");
    engine.initialize(&vault, &password).unwrap();
    let h = engine.authenticate(&vault, &password).unwrap();
    let (result, entries) = import(&mut engine, &h, &source);
    assert_eq!(result.unwrap_err().code, ErrorCode::PathUnsafe);
    assert!(entries.iter().all(|e| !e.path.starts_with("link")), "nothing behind the link was reported");
    assert!(
        list(&mut engine, &h, true).iter().all(|e| !e.path.starts_with("link")),
        "nothing behind the link was copied"
    );
    engine.close(h).unwrap();

    // A link as the source root is refused too.
    let root_link = r.path("root-link");
    make_dir_link(&root_link, &source);
    let vault2 = r.path("vault2");
    engine.initialize(&vault2, &password).unwrap();
    let h = engine.authenticate(&vault2, &password).unwrap();
    let (result, entries) = import(&mut engine, &h, &root_link);
    assert_eq!(result.unwrap_err().code, ErrorCode::PathUnsafe);
    assert!(entries.is_empty());
    assert!(list(&mut engine, &h, false).is_empty());
    engine.close(h).unwrap();

    // The link target and the links themselves are untouched.
    assert_same_tree(&outside_before, &inventory(&outside), "link target");
    assert_eq!(fs::read(outside.join("keep.txt")).unwrap(), b"must stay untouched");
    assert!(fs::symlink_metadata(&link).is_ok() && fs::symlink_metadata(&root_link).is_ok());
    assert_eq!(fs::read(source.join("a.txt")).unwrap(), b"a");

    // Two names that differ only in Unicode form can't share a folder in a vault.
    let clash = r.path("clash");
    fs::create_dir(&clash).unwrap();
    fs::write(clash.join("caf\u{e9}.txt"), b"nfc").unwrap();
    fs::write(clash.join("cafe\u{301}.txt"), b"nfd").unwrap();
    if holds_both_forms(&clash) {
        let vault3 = r.path("vault3");
        engine.initialize(&vault3, &password).unwrap();
        let h = engine.authenticate(&vault3, &password).unwrap();
        assert_eq!(import(&mut engine, &h, &clash).0.unwrap_err().code, ErrorCode::PathUnsafe);
        engine.close(h).unwrap();
    }
    Box::new(engine).shutdown().unwrap();
}

#[test]
fn rewrap_stage_commit_finish() {
    let Some(r) = real("rewrap_stage_commit_finish") else { return };
    let source = r.path("source");
    build_sample_tree(&source);
    let mut engine = r.spawn();
    let vault = r.path("vault");
    let old = pw("the original passphrase");
    let new = pw("a different long passphrase \u{1f511}");
    let id = engine.initialize(&vault, &old).unwrap();
    let h = engine.authenticate(&vault, &old).unwrap();
    let (result, imported) = import(&mut engine, &h, &source);
    result.unwrap();
    engine.close(h).unwrap();

    let d_before = snapshot(&vault.join("d"));
    assert!(d_before.len() > 10, "the vault holds encrypted files");
    let config_before = fs::read(vault.join(VAULT_CONFIG_FILE)).unwrap();
    let live_before = fs::read(vault.join(MASTERKEY_FILE)).unwrap();
    let op = OperationId::new_random();
    let staged = vault.join(rewrap_staged_name(op));
    let backup = vault.join(rewrap_backup_name(op));

    // Stage: a verified new key file next to the unchanged live one.
    let other_op = OperationId::new_random();
    let err = engine.rewrap_stage(&vault, other_op, &pw("not the password"), &new).unwrap_err();
    assert_eq!(err.code, ErrorCode::AuthFailedOrKeyMetadataInvalid);
    assert!(!vault.join(rewrap_staged_name(other_op)).exists());
    engine.rewrap_stage(&vault, op, &old, &new).unwrap();
    assert!(staged.is_file());
    assert_eq!(fs::read(vault.join(MASTERKEY_FILE)).unwrap(), live_before);
    assert_eq!(engine.rewrap_stage(&vault, op, &old, &new).unwrap_err().code, ErrorCode::DestinationExists);
    let h = engine.authenticate(&vault, &old).unwrap();
    engine.close(h).unwrap();
    assert_eq!(engine.authenticate(&vault, &new).unwrap_err().code, ErrorCode::AuthFailedOrKeyMetadataInvalid);

    // Commit: backup of the old live file, staged file moved over the live one.
    engine.rewrap_commit(&vault, op, &new).unwrap();
    assert!(!staged.exists());
    assert_eq!(fs::read(&backup).unwrap(), live_before);
    assert_ne!(fs::read(vault.join(MASTERKEY_FILE)).unwrap(), live_before);
    // A retried commit is harmless.
    engine.rewrap_commit(&vault, op, &new).unwrap();

    // Finish: old password rejected, new accepted, leftovers gone.
    assert!(engine.rewrap_finish(&vault, op, &new, &old).unwrap());
    assert!(!backup.exists() && !staged.exists());
    let left: Vec<String> = names_in(&vault).into_iter().filter(|n| n.contains(".lockwell-")).collect();
    assert_eq!(left, [SPARE_KEY_FILE], "no rewrap files are left, only the spare key file");
    assert_eq!(fs::read(vault.join(SPARE_KEY_FILE)).unwrap(), fs::read(vault.join(MASTERKEY_FILE)).unwrap());
    assert_eq!(engine.authenticate(&vault, &old).unwrap_err().code, ErrorCode::AuthFailedOrKeyMetadataInvalid);
    assert_eq!(snapshot(&vault.join("d")), d_before, "no encrypted file changed");
    assert_eq!(fs::read(vault.join(VAULT_CONFIG_FILE)).unwrap(), config_before);

    let h = engine.authenticate(&vault, &new).unwrap();
    assert_eq!(h.engine_vault_id(), id);
    assert_eq!(by_path(&list(&mut engine, &h, true)), by_path(&imported), "contents after the password change");
    engine.close(h).unwrap();
    assert_eq!(snapshot(&vault.join("d")), d_before, "reading doesn't change encrypted files");
    Box::new(engine).shutdown().unwrap();
}

#[test]
fn audit_finds_items_a_listing_hides() {
    let test = "audit_finds_items_a_listing_hides";
    let Some(r) = real(test) else { return };
    let password = pw("audit test password");
    let source = r.path("source");
    build_sample_tree(&source);
    let mut engine = r.spawn();
    let vault = r.path("vault");
    engine.initialize(&vault, &password).unwrap();
    let h = engine.authenticate(&vault, &password).unwrap();
    import(&mut engine, &h, &source).0.unwrap();
    let audit = engine.audit_vault(&h, &CancelToken::new()).unwrap();
    assert_eq!(audit.hidden_items, 0, "{audit:?}");
    assert_eq!(audit.listed_items, audit.stored_items);
    let listed = list(&mut engine, &h, false).len() as u64;
    assert_eq!(audit.listed_items, listed);
    engine.close(h).unwrap();

    // Empty every folder record, as a sync conflict or a power cut can: the listing then
    // hides those folders and everything in them, and only the audit notices.
    let mut emptied = 0;
    for level1 in fs::read_dir(vault.join("d")).unwrap() {
        for content in fs::read_dir(level1.unwrap().path()).unwrap() {
            for node in fs::read_dir(content.unwrap().path()).unwrap() {
                let record = node.unwrap().path().join("dir.c9r");
                if record.is_file() {
                    fs::write(&record, b"").unwrap();
                    emptied += 1;
                }
            }
        }
    }
    assert!(emptied > 0, "the sample tree has folders");
    let h = engine.authenticate(&vault, &password).unwrap();
    let shown = list(&mut engine, &h, false).len() as u64;
    assert!(shown < listed, "the listing hides the damaged folders");
    let audit = engine.audit_vault(&h, &CancelToken::new()).unwrap();
    assert!(audit.hidden_items > 0, "{audit:?}");
    engine.close(h).unwrap();
    Box::new(engine).shutdown().unwrap();
}

#[test]
fn rewrap_abort_keeps_the_old_password() {
    let Some(r) = real("rewrap_abort_keeps_the_old_password") else { return };
    let mut engine = r.spawn();
    let vault = r.path("vault");
    let old = pw("the original passphrase");
    let new = pw("the abandoned new passphrase");
    engine.initialize(&vault, &old).unwrap();
    let live_before = fs::read(vault.join(MASTERKEY_FILE)).unwrap();
    let op = OperationId::new_random();
    let staged = vault.join(rewrap_staged_name(op));

    engine.rewrap_stage(&vault, op, &old, &new).unwrap();
    assert!(staged.is_file());
    engine.rewrap_abort(&vault, op).unwrap();
    assert!(!staged.exists());
    assert!(!vault.join(rewrap_backup_name(op)).exists());
    assert_eq!(fs::read(vault.join(MASTERKEY_FILE)).unwrap(), live_before);
    // Aborting again has nothing to do.
    engine.rewrap_abort(&vault, op).unwrap();
    // With nothing staged, a commit can't happen.
    assert_eq!(engine.rewrap_commit(&vault, op, &new).unwrap_err().code, ErrorCode::RecoveryRequired);
    assert_eq!(fs::read(vault.join(MASTERKEY_FILE)).unwrap(), live_before);

    let h = engine.authenticate(&vault, &old).unwrap();
    engine.close(h).unwrap();
    assert_eq!(engine.authenticate(&vault, &new).unwrap_err().code, ErrorCode::AuthFailedOrKeyMetadataInvalid);
    Box::new(engine).shutdown().unwrap();
}

#[test]
fn cancel_between_files_returns_cancelled_promptly() {
    let Some(r) = real("cancel_between_files_returns_cancelled_promptly") else { return };
    const FILES: usize = 2000;
    let source = r.path("source");
    many_files(&source, FILES, 8 * 1024);
    let mut engine = r.spawn();
    let vault = r.path("vault");
    let password = pw("cancel test password");
    engine.initialize(&vault, &password).unwrap();
    let h = engine.authenticate(&vault, &password).unwrap();

    let cancel = CancelToken::new();
    let trigger = cancel.clone();
    let cancelled_at = Arc::new(Mutex::new(None::<Instant>));
    let at = Arc::clone(&cancelled_at);
    let mut sink = move |p: Progress| {
        if p.files_done >= 10 && !trigger.is_cancelled() {
            *at.lock().unwrap() = Some(Instant::now());
            trigger.cancel();
        }
    };
    let mut entries = 0usize;
    let result = engine.import_tree(&h, &source, &mut |_| entries += 1, &mut sink, &cancel);
    let returned = Instant::now();
    let err = result.expect_err("the import finished before the cancel could act: use a bigger tree");
    assert_eq!(err.code, ErrorCode::Cancelled);
    let at = cancelled_at.lock().unwrap().expect("progress triggered the cancel");
    let latency = returned - at;
    assert!(latency < Duration::from_secs(5), "cancel took {latency:?}");
    assert!(entries < FILES, "the import stopped early ({entries} entries)");
    eprintln!("cancel between files: answered {latency:?} after the cancel, {entries} entries reported");
    // The worker is still in a good state.
    assert_eq!(engine.client_state(), ClientState::Ready);
    engine.close(h).unwrap();
    let h = engine.authenticate(&vault, &password).unwrap();
    engine.close(h).unwrap();
    Box::new(engine).shutdown().unwrap();
}

#[test]
fn cancel_inside_a_large_file_returns_cancelled_promptly() {
    let Some(r) = real("cancel_inside_a_large_file_returns_cancelled_promptly") else { return };
    const SIZE_MIB: usize = 256;
    let source = r.path("source");
    fs::create_dir(&source).unwrap();
    {
        let mut f = fs::File::create(source.join("large.bin")).unwrap();
        let chunk = pattern(MIB, 99);
        for _ in 0..SIZE_MIB {
            f.write_all(&chunk).unwrap();
        }
    }
    let mut engine = r.spawn();
    let vault = r.path("vault");
    let password = pw("cancel test password");
    engine.initialize(&vault, &password).unwrap();
    let h = engine.authenticate(&vault, &password).unwrap();

    let cancel = CancelToken::new();
    let trigger = cancel.clone();
    let cancelled_at = Arc::new(Mutex::new(None::<Instant>));
    let at = Arc::clone(&cancelled_at);
    let mut sink = move |p: Progress| {
        if p.bytes_done > 0 && !trigger.is_cancelled() {
            *at.lock().unwrap() = Some(Instant::now());
            trigger.cancel();
        }
    };
    let mut entries = 0usize;
    let result = engine.import_tree(&h, &source, &mut |_| entries += 1, &mut sink, &cancel);
    let returned = Instant::now();
    let err = result.expect_err("the import finished before the cancel could act");
    assert_eq!(err.code, ErrorCode::Cancelled);
    let at = cancelled_at.lock().unwrap().expect("progress triggered the cancel");
    let latency = returned - at;
    // The worker checks every 64 MiB inside a file.
    assert!(latency < Duration::from_secs(10), "cancel took {latency:?}");
    assert_eq!(entries, 0, "the file was never finished");
    eprintln!("cancel inside a {SIZE_MIB} MiB file: answered {latency:?} after the cancel");
    assert_eq!(engine.client_state(), ClientState::Ready);
    engine.close(h).unwrap();
    Box::new(engine).shutdown().unwrap();
}

#[test]
fn killed_worker_mid_import_fails_fast() {
    let Some(r) = real("killed_worker_mid_import_fails_fast") else { return };
    let source = r.path("source");
    many_files(&source, 2000, 8 * 1024);
    let mut engine = r.spawn();
    let vault = r.path("vault");
    let password = pw("kill test password");
    engine.initialize(&vault, &password).unwrap();
    let h = engine.authenticate(&vault, &password).unwrap();

    let pid = engine.process_id();
    let killed_at = Arc::new(Mutex::new(None::<Instant>));
    let at = Arc::clone(&killed_at);
    let mut sink = move |p: Progress| {
        let mut at = at.lock().unwrap();
        if p.files_done >= 10 && at.is_none() {
            kill_process(pid);
            *at = Some(Instant::now());
        }
    };
    let result = engine.import_tree(&h, &source, &mut |_| {}, &mut sink, &CancelToken::new());
    let returned = Instant::now();
    let err = result.expect_err("the import finished before the kill: use a bigger tree");
    let at = killed_at.lock().unwrap().expect("progress triggered the kill");
    let latency = returned - at;
    assert_eq!(err.code, ErrorCode::WriteOutcomeUnknown, "an import cut short leaves the vault in an unknown state");
    assert!(latency < Duration::from_secs(10), "the client needed {latency:?} to notice");
    assert_eq!(engine.client_state(), ClientState::Exited);
    eprintln!("killed worker during import: error {latency:?} after the kill");

    // Later calls fail at once, and dropping the engine doesn't hang.
    let t = Instant::now();
    assert_eq!(engine.hello().unwrap_err().code, ErrorCode::Internal);
    assert!(t.elapsed() < Duration::from_secs(1));
    let t = Instant::now();
    drop(engine);
    assert!(t.elapsed() < Duration::from_secs(10));
}

#[test]
fn killed_idle_worker_fails_the_next_call_fast() {
    let Some(r) = real("killed_idle_worker_fails_the_next_call_fast") else { return };
    let mut engine = r.spawn();
    let vault = r.path("vault");
    let password = pw("kill test password");
    engine.initialize(&vault, &password).unwrap();
    let h = engine.authenticate(&vault, &password).unwrap();
    kill_process(engine.process_id());
    thread::sleep(Duration::from_millis(300));
    let t = Instant::now();
    let err = engine.list_tree(&h, true, &mut |_| {}, &mut NoProgress, &CancelToken::new()).unwrap_err();
    assert_eq!(err.code, ErrorCode::Internal);
    assert!(t.elapsed() < Duration::from_secs(5), "the client needed {:?}", t.elapsed());
    assert_eq!(engine.client_state(), ClientState::Exited);
    let t = Instant::now();
    drop(engine);
    assert!(t.elapsed() < Duration::from_secs(10));
}

/// Starts the worker with the same arguments as `WorkerEngine` and returns a bare protocol
/// client, so a test can see the worker's own answers and exit status.
fn raw_worker(r: &Real) -> (Child, ProtocolClient<ChildStdin>) {
    let config = r.config();
    fs::create_dir_all(&config.error_dir).unwrap();
    let mut child = Command::new(&config.java)
        .args(config.jvm_args().unwrap())
        .env_remove("JAVA_TOOL_OPTIONS")
        .env_remove("_JAVA_OPTIONS")
        .env_remove("JDK_JAVA_OPTIONS")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let stdout = child.stdout.take().unwrap();
    let stdin = child.stdin.take().unwrap();
    let client = ProtocolClient::new(BufReader::new(stdout), stdin, ClientTimings::default()).unwrap();
    (child, client)
}

/// The JVM writes its own log lines (unified logging warnings and errors, crash banners) to
/// stdout by default, which is the protocol channel. The hardening flags must send them to
/// stderr, or one JVM log line breaks the protocol and the worker is stopped.
#[test]
fn jvm_log_lines_never_reach_the_protocol_channel() {
    let Some(r) = real("jvm_log_lines_never_reach_the_protocol_channel") else { return };
    let config = r.config();
    fs::create_dir_all(&config.error_dir).unwrap();
    let mut args = config.jvm_args().unwrap();
    let jar_at = args.iter().position(|a| a == "-jar").expect("the arguments end with -jar <jar>");
    // A shared archive that doesn't exist makes the JVM log `[error][cds] ...` at startup.
    let mut missing = std::ffi::OsString::from("-XX:SharedArchiveFile=");
    missing.push(r.path("missing.jsa"));
    args.insert(jar_at, missing);
    let mut child = Command::new(&config.java)
        .args(&args)
        .env_remove("JAVA_TOOL_OPTIONS")
        .env_remove("_JAVA_OPTIONS")
        .env_remove("JDK_JAVA_OPTIONS")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let stdout = child.stdout.take().unwrap();
    let stdin = child.stdin.take().unwrap();
    let mut stderr = child.stderr.take().unwrap();
    let stderr_reader = thread::spawn(move || {
        let mut text = String::new();
        let _ = stderr.read_to_string(&mut text);
        text
    });
    let mut client = ProtocolClient::new(BufReader::new(stdout), stdin, ClientTimings::default()).unwrap();
    let hello = client.call::<HelloResult>(RequestOp::Hello, None, &mut no_events);
    let _: Option<EmptyResult> = client.call(RequestOp::Shutdown, None, &mut no_events).ok();
    client.close_writer();
    if wait_exit(&mut child, Duration::from_secs(10)).is_none() {
        let _ = child.kill();
        let _ = child.wait();
    }
    let stderr_text = stderr_reader.join().unwrap();
    let hello = hello.expect("a JVM log line must not break the protocol");
    assert_eq!(hello.protocol_version, 1);
    assert!(stderr_text.contains("cds"), "the JVM log line went to stderr instead");
}

#[test]
fn mount_without_a_provider_is_dependency_missing() {
    let Some(r) = real("mount_without_a_provider_is_dependency_missing") else { return };
    if flag(ENV_EXPECT_MOUNT) {
        eprintln!("mount_without_a_provider_is_dependency_missing: skipped because a mount provider is expected");
        return;
    }
    let target = if cfg!(windows) {
        MountTarget::DriveLetter('Q')
    } else {
        let dir = r.path("mnt");
        fs::create_dir(&dir).unwrap();
        MountTarget::Directory(dir)
    };
    let password = pw("mount test password");

    // Through the engine: the client refuses from the hello capabilities.
    let mut engine = r.spawn();
    let vault = r.path("vault");
    engine.initialize(&vault, &password).unwrap();
    let h = engine.authenticate(&vault, &password).unwrap();
    let err = engine.mount(&h, &target, AccessMode::ReadWrite, "Personal").unwrap_err();
    assert_eq!(err.code, ErrorCode::DependencyMissing);
    assert!(!engine.mount_possibly_active());
    assert_eq!(engine.unmount(&h).unwrap(), CloseReport::Clean, "unmount of a handle that isn't mounted");
    engine.close(h).unwrap();
    Box::new(engine).shutdown().unwrap();

    // The worker itself answers DEPENDENCY_MISSING, and exits with status 0 after shutdown.
    let (mut child, mut client) = raw_worker(&r);
    let hello: HelloResult = client.call(RequestOp::Hello, None, &mut no_events).unwrap();
    assert!(!hello.capabilities.mount && hello.capabilities.mount_providers.is_empty());
    let vault_dir = vault.to_str().unwrap();
    let auth: AuthenticateResult = client
        .call(RequestOp::Authenticate { vault_dir, password: SecretStr(&password) }, None, &mut no_events)
        .unwrap();
    let mount_point = target.to_wire().unwrap();
    let request = RequestOp::Mount {
        handle: &auth.handle,
        mount_point: &mount_point,
        read_only: false,
        volume_name: "Personal",
        root: None,
    };
    let err = client.call::<MountResult>(request, None, &mut no_events).unwrap_err();
    assert_eq!(err.code, ErrorCode::DependencyMissing);
    assert_eq!(client.state(), ClientState::Ready);
    let _: EmptyResult = client.call(RequestOp::Shutdown, None, &mut no_events).unwrap();
    let status = wait_exit(&mut child, Duration::from_secs(10)).expect("the worker exits after shutdown");
    assert_eq!(status.code(), Some(0));

    // stdin EOF: the worker closes its open vault and exits with status 0 by itself.
    let (mut child, mut client) = raw_worker(&r);
    let init: InitializeResult = client
        .call(
            RequestOp::Initialize { vault_dir: r.path("vault2").to_str().unwrap(), password: SecretStr(&password) },
            None,
            &mut no_events,
        )
        .unwrap();
    let auth: AuthenticateResult = client
        .call(
            RequestOp::Authenticate { vault_dir: r.path("vault2").to_str().unwrap(), password: SecretStr(&password) },
            None,
            &mut no_events,
        )
        .unwrap();
    assert_eq!(auth.engine_vault_id, init.engine_vault_id);
    client.close_writer();
    let status = wait_exit(&mut child, Duration::from_secs(10)).expect("the worker exits on stdin EOF");
    assert_eq!(status.code(), Some(0));
}

// ---------------------------------------------------------------- real mounts

/// Drive letters in `lockwell_platform`'s order (`DRIVE_LETTER_PREFERENCE`). Never A, B or C.
#[cfg(windows)]
const DRIVE_LETTERS: &str = "VWXYZUTSRQPONMLKJIHGFED";

/// How long the worker waits for open files to close before it answers `openHandles`
/// (protocol section 4.11).
const OPEN_HANDLE_WAIT: Duration = Duration::from_secs(3);

/// Tests in this file run in parallel threads. Two mount tests at once would pick the same free
/// drive letter, so each holds this lock from choosing a target until its mount is gone.
static MOUNT_TESTS: Mutex<()> = Mutex::new(());

fn mount_tests_one_at_a_time() -> std::sync::MutexGuard<'static, ()> {
    MOUNT_TESTS.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// A mount target nothing uses, chosen the way `lockwell_platform` allocates one. Windows:
/// the first letter in the platform's order that isn't a drive, a DOS device or a remembered
/// network mapping. Elsewhere: a new empty private folder under `root`.
#[cfg(windows)]
fn free_mount_target(_root: &Path) -> MountTarget {
    use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, GetLastError};
    use windows_sys::Win32::Storage::FileSystem::{GetLogicalDrives, QueryDosDeviceW};

    // SAFETY: no arguments. Returns 0 on failure.
    let logical = unsafe { GetLogicalDrives() };
    assert_ne!(logical, 0, "GetLogicalDrives failed");
    for letter in DRIVE_LETTERS.chars() {
        if logical & (1u32 << (letter as u8 - b'A')) != 0 {
            continue;
        }
        let name: Vec<u16> = format!("{letter}:").encode_utf16().chain([0]).collect();
        let mut target = vec![0u16; 1024];
        // SAFETY: `name` is NUL-terminated and `target` is writable for its full length.
        let n = unsafe { QueryDosDeviceW(name.as_ptr(), target.as_mut_ptr(), target.len() as u32) };
        // SAFETY: reads the calling thread's last error code.
        if n != 0 || unsafe { GetLastError() } != ERROR_FILE_NOT_FOUND {
            continue;
        }
        let reg = Command::new("reg")
            .args(["query", &format!(r"HKCU\Network\{letter}")])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .expect("reg.exe runs");
        if reg.success() {
            continue;
        }
        return MountTarget::DriveLetter(letter);
    }
    panic!("no free drive letter between D and Z");
}

#[cfg(not(windows))]
fn free_mount_target(root: &Path) -> MountTarget {
    use std::os::unix::fs::DirBuilderExt;
    let dir = root.join("mnt");
    fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
    MountTarget::Directory(dir)
}

/// True while the mount is visible: the drive letter exists (Windows), or the folder shows the
/// vault's files (an unmounted test folder is empty).
fn mount_visible(mount_point: &Path) -> bool {
    if cfg!(windows) {
        mount_point.exists()
    } else {
        fs::read_dir(mount_point).map(|mut entries| entries.next().is_some()).unwrap_or(true)
    }
}

/// Waits up to 10 seconds for a clean unmount to show, then fails.
fn assert_mount_gone(mount_point: &Path) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while mount_visible(mount_point) {
        assert!(Instant::now() < deadline, "{} is still there after a clean unmount", mount_point.display());
        thread::sleep(Duration::from_millis(100));
    }
}

/// Graceful unmount, retried for about a minute. Never forced.
fn unmount_for_cleanup(engine: &mut WorkerEngine, h: &VaultHandle) {
    for _ in 0..20 {
        match engine.unmount(h) {
            Ok(CloseReport::Clean) => return,
            Ok(report) => eprintln!("cleanup unmount: {report:?}, retrying"),
            Err(e) => {
                eprintln!("cleanup unmount failed: {e}, retrying");
                thread::sleep(Duration::from_secs(1));
            }
        }
    }
    panic!("the test mount couldn't be removed. The worker keeps retrying until it exits.");
}

/// Plan 6.4 and AC-07 through the Rust client: files read and written through a real mount,
/// unmount refused while a program holds a file open with a write still in its own buffer (and
/// while a file is open only for reading), then clean once it's closed, with every change in
/// the vault afterwards.
#[test]
fn mount_reads_writes_and_refuses_unmount_while_a_file_is_open() {
    let test = "mount_reads_writes_and_refuses_unmount_while_a_file_is_open";
    let Some(r) = real(test) else { return };
    if !flag(ENV_EXPECT_MOUNT) {
        eprintln!("{test}: skipped because {ENV_EXPECT_MOUNT} isn't 1");
        return;
    }
    let password = pw("mount test password");
    let source = r.path("source");
    fs::create_dir_all(source.join("dir")).unwrap();
    fs::write(source.join("first.txt"), pattern(5000, 21)).unwrap();
    fs::write(source.join("dir").join("second.bin"), pattern(300 * 1024, 22)).unwrap();
    let expected_source = inventory(&source);
    let _one_at_a_time = mount_tests_one_at_a_time();
    let changed = pattern(7000, 23);
    let added = pattern(40 * 1024, 24);
    let pending = pattern(20 * 1024, 25);

    let mut engine = r.spawn();
    assert!(engine.info().capabilities.mount, "{ENV_EXPECT_MOUNT}=1 but the worker found no mount provider");
    let vault = r.path("vault");
    engine.initialize(&vault, &password).unwrap();
    let h = engine.authenticate(&vault, &password).unwrap();
    import(&mut engine, &h, &source).0.unwrap();
    let target = free_mount_target(r.tmp.path());
    let mount_point = PathBuf::from(target.to_wire().unwrap());

    // Everything that runs while a mount may exist. Whatever happens in here, the mount is
    // removed below before the test ends.
    let outcome = panic::catch_unwind(AssertUnwindSafe(|| {
        let info = engine.mount(&h, &target, AccessMode::ReadWrite, "Lockwell test").unwrap();
        assert_eq!(info.mount_point, mount_point);
        if cfg!(windows) {
            assert_eq!(info.provider, "WinFsp");
        }
        let seen = inventory(&mount_point);
        assert_eq!(seen.keys().collect::<Vec<_>>(), expected_source.keys().collect::<Vec<_>>());
        for (path, item) in &expected_source {
            assert_eq!(
                (seen[path].kind, seen[path].size, seen[path].sha256),
                (item.kind, item.size, item.sha256),
                "{path}"
            );
        }
        fs::write(mount_point.join("first.txt"), &changed).unwrap();
        fs::write(mount_point.join("added.bin"), &added).unwrap();
        fs::create_dir(mount_point.join("made here")).unwrap();
        assert_eq!(fs::read(mount_point.join("first.txt")).unwrap(), changed);
        // The writes above are file activity. Windows may still be closing the last file (or
        // a virus scanner may be reading it), so open handles may still be counted.
        let activity = engine.mount_activity(&h).unwrap();
        assert!(activity.idle < Duration::from_secs(10), "{activity:?}");
        assert_eq!(activity.failed_writes, 0, "every save reached storage");
        assert!(engine.info().capabilities.failed_writes);
        {
            let _held = fs::File::open(mount_point.join("first.txt")).unwrap();
            let activity = engine.mount_activity(&h).unwrap();
            assert!(activity.open_handles >= 1, "{activity:?}");
            assert_eq!(activity.idle, Duration::ZERO, "an open file is activity");
        }

        // A program holds a file open with a write still in its own buffer.
        let mut editor =
            BufWriter::with_capacity(64 * 1024, fs::File::create(mount_point.join("pending.txt")).unwrap());
        editor.write_all(&pending).unwrap();
        let started = Instant::now();
        assert_eq!(engine.unmount(&h).unwrap(), CloseReport::OpenHandles);
        assert!(
            started.elapsed() >= OPEN_HANDLE_WAIT - Duration::from_millis(200),
            "the worker waits for open files first"
        );
        assert!(engine.mount_possibly_active());
        assert!(mount_visible(&mount_point), "a refused unmount leaves the mount in place");
        assert_eq!(fs::read(mount_point.join("added.bin")).unwrap(), added);

        // The program saves and closes. A file open only for reading blocks as well.
        let file = editor.into_inner().unwrap();
        file.sync_all().unwrap();
        drop(file);
        let reader = fs::File::open(mount_point.join("added.bin")).unwrap();
        assert_eq!(engine.unmount(&h).unwrap(), CloseReport::OpenHandles);
        drop(reader);

        assert_eq!(
            engine.unmount_outcome(&h).unwrap(),
            UnmountOutcome { report: CloseReport::Clean, mounted: Some(false), failed_writes: 0 }
        );
        assert!(!engine.mount_possibly_active());
        assert_mount_gone(&mount_point);
    }));
    if engine.mount_possibly_active() {
        unmount_for_cleanup(&mut engine, &h);
    }
    assert_mount_gone(&mount_point);
    if let Err(failure) = outcome {
        let _ = engine.close(h);
        let _ = Box::new(engine).shutdown();
        panic::resume_unwind(failure);
    }

    // Every change reached the vault, the buffered write included.
    let listed = by_path(&list(&mut engine, &h, true));
    let digest = |data: &[u8]| -> Option<[u8; 32]> { Some(Sha256::digest(data).into()) };
    let files: BTreeMap<&str, Option<[u8; 32]>> = listed
        .iter()
        .filter(|(_, e)| e.kind == TreeEntryKind::File)
        .map(|(path, e)| (path.as_str(), e.sha256))
        .collect();
    let expected: BTreeMap<&str, Option<[u8; 32]>> = BTreeMap::from([
        ("added.bin", digest(&added)),
        ("dir/second.bin", expected_source["dir/second.bin"].sha256),
        ("first.txt", digest(&changed)),
        ("pending.txt", digest(&pending)),
    ]);
    assert_eq!(files, expected);
    let dirs: Vec<&str> =
        listed.iter().filter(|(_, e)| e.kind == TreeEntryKind::Dir).map(|(path, _)| path.as_str()).collect();
    assert_eq!(dirs, ["dir", "made here"]);
    engine.close(h).unwrap();
    Box::new(engine).shutdown().unwrap();
}

// ---------------------------------------------------------------- single files (protocol 4.11, 4.14 to 4.16)

const FILE_DOC: &str =
    r#"{"schemaVersion":1,"kind":"file","primaryName":"Passport scan.pdf","createdAtUnix":1733300000}"#;

fn import_one(engine: &mut dyn VaultEngine, h: &VaultHandle, source: &Path, dest: &str) -> LwResult<TreeEntry> {
    engine.import_file(h, source, dest, &mut NoProgress, &CancelToken::new())
}

fn export_one(engine: &mut dyn VaultEngine, h: &VaultHandle, src: &str, dest: &Path) -> LwResult<TreeEntry> {
    engine.export_file(h, src, dest, &mut NoProgress, &CancelToken::new())
}

/// The single file, metadata and mount root rules both engines must share, on a vault laid out
/// like a protected file (`content/` plus `.lockwell/item.json`). `root` is an empty private
/// folder. Nothing is ever mounted here: every mount root tried is refused, and the target is
/// a folder (never a drive letter on Windows).
fn file_conformance(engine: &mut dyn VaultEngine, root: &Path) {
    let a = pw("file conformance password");
    let vault = root.join("file-vault");
    engine.initialize(&vault, &a).unwrap();
    let h = engine.authenticate(&vault, &a).unwrap();
    let sources = root.join("sources");
    fs::create_dir(&sources).unwrap();
    let source = sources.join("Passport scan.pdf");
    fs::write(&source, pattern(BIG_FILE_BYTES + 17, 31)).unwrap();
    let readme = sources.join("README");
    fs::write(&readme, b"").unwrap();
    let expected = inventory(&sources);
    let folder = root.join("folder");
    fs::create_dir(&folder).unwrap();
    let link = root.join("link");
    make_dir_link(&link, &folder);

    // Refusals leave the vault empty.
    assert_eq!(code(import_one(engine, &h, &root.join("missing.pdf"), "content/x")), ErrorCode::InvalidSelection);
    assert_eq!(code(import_one(engine, &h, &folder, "content/x")), ErrorCode::InvalidSelection);
    assert_eq!(code(import_one(engine, &h, &link, "content/x")), ErrorCode::PathUnsafe);
    assert_eq!(code(import_one(engine, &h, Path::new("relative.pdf"), "content/x")), ErrorCode::PathUnsafe);
    for bad in [
        "",
        "/content/x",
        "content/../x",
        "content//x",
        "content/a:b",
        "content/con.txt",
        "content/trailing.",
        "content/cafe\u{301}",
    ] {
        assert_eq!(code(import_one(engine, &h, &source, bad)), ErrorCode::PathUnsafe, "{bad:?}");
    }
    assert!(list(engine, &h, false).is_empty(), "a refused import adds nothing");

    // One file in, with the hash, size and time of what was read. Never overwritten.
    let entry = import_one(engine, &h, &source, "content/Passport scan.pdf").unwrap();
    let item = &expected["Passport scan.pdf"];
    assert_eq!(entry.path, "content/Passport scan.pdf");
    assert_eq!(
        (entry.kind, entry.size, entry.sha256, entry.mtime_ms),
        (TreeEntryKind::File, item.size, item.sha256, Some(item.mtime_ms))
    );
    assert_eq!(code(import_one(engine, &h, &readme, "content/Passport scan.pdf")), ErrorCode::DestinationExists);
    assert_eq!(code(import_one(engine, &h, &readme, FILE_CONTENT_DIR)), ErrorCode::DestinationExists);
    assert_eq!(code(import_one(engine, &h, &readme, "content/Passport scan.pdf/x")), ErrorCode::InvalidSelection);
    import_one(engine, &h, &readme, "content/README").unwrap();

    // Metadata under .lockwell/ only, strict JSON, replaced as a whole.
    assert_eq!(engine.read_metadata(&h, ITEM_METADATA_PATH).unwrap(), None);
    engine.write_metadata(&h, ITEM_METADATA_PATH, "{}").unwrap();
    engine.write_metadata(&h, ITEM_METADATA_PATH, FILE_DOC).unwrap();
    assert_eq!(engine.read_metadata(&h, ITEM_METADATA_PATH).unwrap().as_deref(), Some(FILE_DOC));
    assert_eq!(engine.read_metadata(&h, ".lockwell/other.json").unwrap(), None);
    for bad in ["item.json", ".lockwell", "content/item.json", ".lockwell/../x", ".lockwell/a:b"] {
        assert_eq!(code(engine.write_metadata(&h, bad, "{}")), ErrorCode::PathUnsafe, "{bad}");
        assert_eq!(code(engine.read_metadata(&h, bad)), ErrorCode::PathUnsafe, "{bad}");
    }
    for bad in ["[]", r#"{"a":1,"a":2}"#, "{", r#"{"a":1e400}"#] {
        assert_eq!(code(engine.write_metadata(&h, ITEM_METADATA_PATH, bad)), ErrorCode::Internal, "{bad}");
    }
    assert_eq!(
        engine.read_metadata(&h, ITEM_METADATA_PATH).unwrap().as_deref(),
        Some(FILE_DOC),
        "refusals change nothing"
    );

    // The layout of a protected file, and nothing else (no temporary file left by the writes).
    let paths: Vec<String> = by_path(&list(engine, &h, true)).into_keys().collect();
    assert_eq!(paths, [".lockwell", ".lockwell/item.json", "content", "content/Passport scan.pdf", "content/README"]);

    // One file out, never over an existing file.
    let restored = root.join("restored");
    fs::create_dir(&restored).unwrap();
    let dest = restored.join("Passport scan.pdf");
    let out = export_one(engine, &h, "content/Passport scan.pdf", &dest).unwrap();
    assert_eq!((out.size, out.sha256), (item.size, item.sha256));
    let got = inventory(&restored);
    assert_eq!((got["Passport scan.pdf"].sha256, got["Passport scan.pdf"].mtime_ms), (item.sha256, item.mtime_ms));
    fs::write(restored.join("keep.txt"), b"keep me").unwrap();
    assert_eq!(
        code(export_one(engine, &h, "content/README", &restored.join("keep.txt"))),
        ErrorCode::DestinationExists
    );
    assert_eq!(fs::read(restored.join("keep.txt")).unwrap(), b"keep me");
    let fresh = restored.join("fresh");
    assert_eq!(code(export_one(engine, &h, "content/README", &root.join("no").join("x"))), ErrorCode::InvalidSelection);
    assert_eq!(code(export_one(engine, &h, "content/README", Path::new("relative"))), ErrorCode::PathUnsafe);
    assert_eq!(code(export_one(engine, &h, "content/missing", &fresh)), ErrorCode::PayloadMissing);
    assert_eq!(code(export_one(engine, &h, FILE_CONTENT_DIR, &fresh)), ErrorCode::InvalidSelection);
    assert_eq!(code(export_one(engine, &h, "content/README/x", &fresh)), ErrorCode::InvalidSelection);
    assert_eq!(code(export_one(engine, &h, "content/../README", &fresh)), ErrorCode::PathUnsafe);
    assert!(!fresh.exists(), "no refusal creates the destination");

    // Mount roots that are refused before anything is mounted.
    let target = MountTarget::Directory(root.join("never-mounted"));
    if engine.hello().unwrap().capabilities.mount {
        for (bad, expected) in [
            ("../content", ErrorCode::PathUnsafe),
            ("", ErrorCode::PathUnsafe),
            ("missing", ErrorCode::PayloadMissing),
            (".lockwell/item.json", ErrorCode::InvalidSelection),
            ("content/README", ErrorCode::InvalidSelection),
            ("content/README/x", ErrorCode::InvalidSelection),
        ] {
            let r = engine.mount_with_root(&h, &target, AccessMode::ReadWrite, "Personal", Some(bad));
            assert_eq!(code(r), expected, "{bad:?}");
        }
    } else {
        let r = engine.mount_with_root(&h, &target, AccessMode::ReadWrite, "Personal", Some(FILE_CONTENT_DIR));
        assert_eq!(code(r), ErrorCode::DependencyMissing);
    }
    // Every refusal was clean: the handle isn't counted as mounted.
    engine.close(h).unwrap();
    let h = engine.authenticate(&vault, &a).unwrap();
    assert_eq!(engine.read_metadata(&h, ITEM_METADATA_PATH).unwrap().as_deref(), Some(FILE_DOC));
    engine.close(h).unwrap();
}

#[cfg(feature = "mock")]
#[test]
fn file_conformance_mock() {
    for fake_mount in [false, true] {
        let tmp = tempfile::tempdir().unwrap();
        let mut engine = lockwell_engine_api::MockEngine::new();
        engine.controller().enable_fake_mount(fake_mount);
        file_conformance(&mut engine, tmp.path());
    }
}

#[test]
fn file_conformance_real_worker() {
    let Some(r) = real("file_conformance_real_worker") else { return };
    let root = r.path("file-conformance");
    fs::create_dir(&root).unwrap();
    let mut engine = r.spawn();
    let caps = engine.info().capabilities.clone();
    assert!(caps.import_file && caps.export_file && caps.metadata && caps.mount_root);
    file_conformance(&mut engine, &root);
    // Nothing on disk in the vault folder holds the original name in clear.
    for (path, _) in snapshot(&root.join("file-vault")) {
        assert!(!path.to_string_lossy().contains("Passport"), "a clear name on disk");
    }
    for (_, bytes) in snapshot(&root.join("file-vault")) {
        assert!(!String::from_utf8_lossy(&bytes).contains("Passport"), "clear content on disk");
    }
    Box::new(engine).shutdown().unwrap();
}

/// A protected file's vault mounted with the content folder as the mount root (plan section 10,
/// AC-22): only the content folder is visible, `.lockwell/` can't be reached, an editor's save
/// (temporary file, then a rename over the original) and its lock file reach the vault, an open
/// file blocks the unmount, and the metadata is unchanged afterwards.
#[test]
fn mount_with_a_content_root_shows_only_the_content_folder() {
    let test = "mount_with_a_content_root_shows_only_the_content_folder";
    let Some(r) = real(test) else { return };
    if !flag(ENV_EXPECT_MOUNT) {
        eprintln!("{test}: skipped because {ENV_EXPECT_MOUNT} isn't 1");
        return;
    }
    let password = pw("content root mount password");
    let source = r.path("Passport.pdf");
    let original = pattern(70 * 1024, 41);
    let saved = pattern(50 * 1024, 42);
    fs::write(&source, &original).unwrap();
    let _one_at_a_time = mount_tests_one_at_a_time();

    let mut engine = r.spawn();
    assert!(engine.info().capabilities.mount, "{ENV_EXPECT_MOUNT}=1 but the worker found no mount provider");
    let vault = r.path("vault");
    engine.initialize(&vault, &password).unwrap();
    let h = engine.authenticate(&vault, &password).unwrap();
    import_one(&mut engine, &h, &source, "content/Passport.pdf").unwrap();
    engine.write_metadata(&h, ITEM_METADATA_PATH, FILE_DOC).unwrap();
    let target = free_mount_target(r.tmp.path());
    let mount_point = PathBuf::from(target.to_wire().unwrap());

    let outcome = panic::catch_unwind(AssertUnwindSafe(|| {
        engine.mount_with_root(&h, &target, AccessMode::ReadWrite, "Lockwell test", Some(FILE_CONTENT_DIR)).unwrap();
        assert_eq!(names_in(&mount_point), ["Passport.pdf"], "only the content folder is mounted");
        assert!(!mount_point.join(".lockwell").exists());
        assert!(!mount_point.join("..").join(".lockwell").join("item.json").exists());
        assert_eq!(fs::read(mount_point.join("Passport.pdf")).unwrap(), original);
        assert_eq!(engine.write_metadata(&h, ITEM_METADATA_PATH, "{}").unwrap_err().code, ErrorCode::ItemBusy);

        // An editor's save: its lock file, a temporary file, then a rename over the original
        // (MoveFileExW with replace on Windows, rename(2) elsewhere).
        fs::write(mount_point.join("~$Passport.pdf"), b"lock").unwrap();
        fs::write(mount_point.join("Passport.pdf.tmp"), &saved).unwrap();
        fs::rename(mount_point.join("Passport.pdf.tmp"), mount_point.join("Passport.pdf")).unwrap();
        assert_eq!(names_in(&mount_point), ["Passport.pdf", "~$Passport.pdf"]);
        assert_eq!(fs::read(mount_point.join("Passport.pdf")).unwrap(), saved);

        // The document is still open in the program: the unmount waits, then refuses.
        let reader = fs::File::open(mount_point.join("Passport.pdf")).unwrap();
        assert_eq!(engine.unmount(&h).unwrap(), CloseReport::OpenHandles);
        assert!(mount_visible(&mount_point), "a refused unmount leaves the mount in place");
        drop(reader);
        assert_eq!(engine.unmount(&h).unwrap(), CloseReport::Clean);
        assert_mount_gone(&mount_point);
    }));
    if engine.mount_possibly_active() {
        unmount_for_cleanup(&mut engine, &h);
    }
    assert_mount_gone(&mount_point);
    if let Err(failure) = outcome {
        let _ = engine.close(h);
        let _ = Box::new(engine).shutdown();
        panic::resume_unwind(failure);
    }

    let digest = |data: &[u8]| -> Option<[u8; 32]> { Some(Sha256::digest(data).into()) };
    let files: BTreeMap<String, Option<[u8; 32]>> = by_path(&list(&mut engine, &h, true))
        .into_iter()
        .filter(|(_, e)| e.kind == TreeEntryKind::File)
        .map(|(path, e)| (path, e.sha256))
        .collect();
    let expected: BTreeMap<String, Option<[u8; 32]>> = BTreeMap::from([
        (ITEM_METADATA_PATH.to_string(), digest(FILE_DOC.as_bytes())),
        ("content/Passport.pdf".to_string(), digest(&saved)),
        ("content/~$Passport.pdf".to_string(), digest(b"lock")),
    ]);
    assert_eq!(files, expected, "the save and the lock file reached the vault, the metadata is unchanged");
    assert_eq!(engine.read_metadata(&h, ITEM_METADATA_PATH).unwrap().as_deref(), Some(FILE_DOC));
    let restored = r.path("restored.pdf");
    export_one(&mut engine, &h, "content/Passport.pdf", &restored).unwrap();
    assert_eq!(fs::read(&restored).unwrap(), saved);
    engine.close(h).unwrap();
    Box::new(engine).shutdown().unwrap();
}

#[test]
fn a_read_only_mount_reads_and_refuses_every_change() {
    let test = "a_read_only_mount_reads_and_refuses_every_change";
    let Some(r) = real(test) else { return };
    if !flag(ENV_EXPECT_MOUNT) {
        eprintln!("{test}: skipped because {ENV_EXPECT_MOUNT} isn't 1");
        return;
    }
    let password = pw("read-only mount password");
    let source = r.path("source");
    let original = pattern(20 * 1024, 51);
    fs::create_dir_all(source.join("folder")).unwrap();
    fs::write(source.join("folder").join("kept.txt"), &original).unwrap();
    let _one_at_a_time = mount_tests_one_at_a_time();

    let mut engine = r.spawn();
    let vault = r.path("vault");
    engine.initialize(&vault, &password).unwrap();
    let h = engine.authenticate(&vault, &password).unwrap();
    import(&mut engine, &h, &source).0.unwrap();
    let target = free_mount_target(r.tmp.path());
    let mount_point = PathBuf::from(target.to_wire().unwrap());

    let outcome = panic::catch_unwind(AssertUnwindSafe(|| {
        engine.mount(&h, &target, AccessMode::ReadOnly, "Lockwell test").unwrap();
        let kept = mount_point.join("folder").join("kept.txt");
        assert_eq!(fs::read(&kept).unwrap(), original, "reading works");
        assert!(fs::write(&kept, b"changed").is_err(), "an existing file can't be written");
        assert!(fs::write(mount_point.join("new.txt"), b"new").is_err(), "a file can't be created");
        assert!(fs::create_dir(mount_point.join("new folder")).is_err(), "a folder can't be created");
        assert!(fs::rename(&kept, mount_point.join("folder").join("moved.txt")).is_err(), "a file can't be moved");
        assert_eq!(fs::read(&kept).unwrap(), original);
        // Windows tells a program its delete is done before the file system is asked (the
        // deletion happens when the file closes), so a refused delete can look successful
        // there (measured on WinFsp 2.2). What counts is that the file stays, on the drive
        // and in the vault (checked below).
        let _ = fs::remove_file(&kept);
        assert_eq!(fs::read(&kept).unwrap(), original, "a file can't be deleted");
        assert_eq!(engine.unmount(&h).unwrap(), CloseReport::Clean);
        assert_mount_gone(&mount_point);
    }));
    if engine.mount_possibly_active() {
        unmount_for_cleanup(&mut engine, &h);
    }
    assert_mount_gone(&mount_point);
    if let Err(failure) = outcome {
        let _ = engine.close(h);
        let _ = Box::new(engine).shutdown();
        panic::resume_unwind(failure);
    }
    let listed = by_path(&list(&mut engine, &h, true));
    assert_eq!(listed.keys().collect::<Vec<_>>(), ["folder", "folder/kept.txt"], "nothing was added or removed");
    engine.close(h).unwrap();
    Box::new(engine).shutdown().unwrap();
}

#[test]
fn passwords_with_spaces_emoji_and_1024_bytes_work() {
    let Some(r) = real("passwords_with_spaces_emoji_and_1024_bytes_work") else { return };
    let cases: Vec<String> = vec![
        "correct horse battery staple".to_string(),
        "  spaces at both ends  ".to_string(),
        "emoji \u{1f510}\u{1f5dd}\u{fe0f} key \u{1f642}".to_string(),
        "a".repeat(1024),
        "\u{1f510}".repeat(256),
        "\u{fc}".repeat(512),
    ];
    let mut engine = r.spawn();
    for (i, text) in cases.iter().enumerate() {
        assert!(text.len() <= 1024);
        let vault = r.path(&format!("vault{i}"));
        let id = engine.initialize(&vault, &pw(text)).unwrap();
        let h = engine.authenticate(&vault, &pw(text)).unwrap();
        assert_eq!(h.engine_vault_id(), id);
        engine.close(h).unwrap();
        // Nothing is trimmed or cut: a nearby password is wrong.
        let mut shorter = text.clone();
        shorter.pop();
        let err = engine.authenticate(&vault, &pw(&shorter)).unwrap_err();
        assert_eq!(err.code, ErrorCode::AuthFailedOrKeyMetadataInvalid, "case {i}");
        if text.trim() != text {
            let err = engine.authenticate(&vault, &pw(text.trim())).unwrap_err();
            assert_eq!(err.code, ErrorCode::AuthFailedOrKeyMetadataInvalid, "case {i} trimmed");
        }
    }
    // Over the 1024 byte bound the client refuses before sending (the controller validates
    // passwords first, so this is a caller bug: INTERNAL) and stays usable.
    let err = engine.initialize(&r.path("too-long"), &pw(&"a".repeat(1025))).unwrap_err();
    assert_eq!(err.code, ErrorCode::Internal);
    assert!(err.message.contains("before sending"));
    assert!(!r.path("too-long").exists());
    assert_eq!(engine.client_state(), ClientState::Ready);
    engine.hello().unwrap();
    Box::new(engine).shutdown().unwrap();

    // The worker enforces the same bound by itself: a malformed request for that id, and it
    // carries on.
    let (mut child, mut client) = raw_worker(&r);
    let long = pw(&"a".repeat(1025));
    let vault_dir = r.path("too-long-raw");
    let request = RequestOp::Initialize { vault_dir: vault_dir.to_str().unwrap(), password: SecretStr(&long) };
    let err = client.call::<InitializeResult>(request, None, &mut no_events).unwrap_err();
    assert_eq!(err.code, ErrorCode::Internal);
    assert!(err.message.contains("malformed"), "{}", err.message);
    assert!(!vault_dir.exists());
    assert_eq!(client.state(), ClientState::Ready);
    let _: HelloResult = client.call(RequestOp::Hello, None, &mut no_events).unwrap();
    let _: EmptyResult = client.call(RequestOp::Shutdown, None, &mut no_events).unwrap();
    assert_eq!(wait_exit(&mut child, Duration::from_secs(10)).and_then(|s| s.code()), Some(0));
}

#[test]
fn nfd_password_unlocks_a_vault_made_with_nfc() {
    let Some(r) = real("nfd_password_unlocks_a_vault_made_with_nfc") else { return };
    let nfc = "Caf\u{e9} cr\u{e8}me \u{c5}ngstr\u{f6}m na\u{ef}ve".to_string();
    let nfd: String = nfc.nfd().collect();
    assert_ne!(nfc.as_bytes(), nfd.as_bytes());
    assert_eq!(nfd.nfc().collect::<String>(), nfc);

    let mut engine = r.spawn();
    let a = r.path("made-with-nfc");
    let id = engine.initialize(&a, &pw(&nfc)).unwrap();
    let h = engine.authenticate(&a, &pw(&nfd)).unwrap();
    assert_eq!(h.engine_vault_id(), id);
    engine.close(h).unwrap();
    // The old password in a password change is normalised too.
    let op = OperationId::new_random();
    engine.rewrap_stage(&a, op, &pw(&nfd), &pw("next passphrase")).unwrap();
    engine.rewrap_abort(&a, op).unwrap();

    let b = r.path("made-with-nfd");
    let id = engine.initialize(&b, &pw(&nfd)).unwrap();
    let h = engine.authenticate(&b, &pw(&nfc)).unwrap();
    assert_eq!(h.engine_vault_id(), id);
    engine.close(h).unwrap();

    // NFC isn't NFKC: a compatibility character stays a different password.
    let c = r.path("ligature");
    engine.initialize(&c, &pw("\u{fb01}nal answer")).unwrap();
    let err = engine.authenticate(&c, &pw("final answer")).unwrap_err();
    assert_eq!(err.code, ErrorCode::AuthFailedOrKeyMetadataInvalid);
    Box::new(engine).shutdown().unwrap();
}

/// Peak working set of a process in bytes, if the platform reports it.
#[cfg(windows)]
fn peak_memory_bytes(pid: u32) -> Option<u64> {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::ProcessStatus::{GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS};
    use windows_sys::Win32::System::Threading::{OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION};
    // SAFETY: OpenProcess takes only integer arguments, no pointers, and returns a handle or null.
    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if handle.is_null() {
        return None;
    }
    let size = u32::try_from(std::mem::size_of::<PROCESS_MEMORY_COUNTERS>()).unwrap();
    let mut counters = PROCESS_MEMORY_COUNTERS { cb: size, ..Default::default() };
    // SAFETY: `handle` is the valid process handle opened above, and `counters` is a writable
    // PROCESS_MEMORY_COUNTERS of `size` bytes that lives until the call returns.
    let ok = unsafe { GetProcessMemoryInfo(handle, &mut counters, size) };
    // SAFETY: `handle` came from OpenProcess above and is closed exactly once.
    unsafe { CloseHandle(handle) };
    (ok != 0).then_some(counters.PeakWorkingSetSize as u64)
}

#[cfg(target_os = "linux")]
fn peak_memory_bytes(pid: u32) -> Option<u64> {
    let status = fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    let line = status.lines().find(|l| l.starts_with("VmHWM:"))?;
    let kib: u64 = line.split_whitespace().nth(1)?.parse().ok()?;
    Some(kib * 1024)
}

#[cfg(not(any(windows, target_os = "linux")))]
fn peak_memory_bytes(_pid: u32) -> Option<u64> {
    None
}

#[test]
fn measurements_single_run() {
    let Some(r) = real("measurements_single_run") else { return };
    let source = r.path("source");
    fs::create_dir(&source).unwrap();
    fs::write(source.join("big file.bin"), pattern(BIG_FILE_BYTES, 3)).unwrap();
    let password = pw("measurement passphrase");
    let cancel = CancelToken::new();

    let t = Instant::now();
    let mut engine = r.spawn();
    let cold_start = t.elapsed();
    let vault = r.path("vault");
    let t = Instant::now();
    engine.initialize(&vault, &password).unwrap();
    let initialize = t.elapsed();
    let t = Instant::now();
    let h = engine.authenticate(&vault, &password).unwrap();
    let authenticate = t.elapsed();
    let t = Instant::now();
    engine.import_tree(&h, &source, &mut |_| {}, &mut NoProgress, &cancel).unwrap();
    let import = t.elapsed();
    let t = Instant::now();
    let listed = list(&mut engine, &h, true);
    let list_hashes = t.elapsed();
    assert_eq!(listed.len(), 1);
    let t = Instant::now();
    engine.export_tree(&h, &r.path("restored"), &mut |_| {}, &mut NoProgress, &cancel).unwrap();
    let export = t.elapsed();
    let peak = peak_memory_bytes(engine.process_id());
    engine.close(h).unwrap();
    Box::new(engine).shutdown().unwrap();

    let mib = BIG_FILE_BYTES as f64 / MIB as f64;
    let rate = |d: Duration| mib / d.as_secs_f64();
    println!("MEASUREMENTS (single run on this machine)");
    println!("  cold start to hello:     {:>8.0} ms", cold_start.as_secs_f64() * 1000.0);
    println!("  initialize (2x scrypt):  {:>8.0} ms", initialize.as_secs_f64() * 1000.0);
    println!("  authenticate (scrypt):   {:>8.0} ms", authenticate.as_secs_f64() * 1000.0);
    println!("  import 3 MiB file:       {:>8.0} ms ({:.1} MiB/s)", import.as_secs_f64() * 1000.0, rate(import));
    println!(
        "  list with hashes:        {:>8.0} ms ({:.1} MiB/s)",
        list_hashes.as_secs_f64() * 1000.0,
        rate(list_hashes)
    );
    println!("  export 3 MiB file:       {:>8.0} ms ({:.1} MiB/s)", export.as_secs_f64() * 1000.0, rate(export));
    match peak {
        Some(bytes) => println!("  worker peak memory:      {:>8.1} MiB (peak working set)", bytes as f64 / MIB as f64),
        None => println!("  worker peak memory:      not available on this platform"),
    }
    assert!(cold_start < Duration::from_secs(60));
}
