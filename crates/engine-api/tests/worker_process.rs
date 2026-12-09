//! WorkerEngine against a real child process: the fake worker binary built with the `mock`
//! feature. Covers spawning with the hardening flags, the hello check, stderr capture,
//! unexpected exits, stalls, cancellation, protocol violations and the Drop rules.

#![cfg(feature = "mock")]

use std::fs;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant};

use lockwell_core::{AccessMode, CancelToken, ErrorCode, NoProgress, OperationId, Progress, ProgressPhase, Secret};
use lockwell_engine_api::{
    ClientState, ClientTimings, CloseReport, ITEM_METADATA_PATH, MountTarget, TreeEntry, TreeEntryKind, TreeSummary,
    UnmountOutcome, VaultEngine, WorkerConfig, WorkerEngine,
};

const FAKE_WORKER: &str = env!("CARGO_BIN_EXE_lockwell-fake-worker");
const VAULT_ID: &str = "b5d77645-c6e4-4b1a-9b75-292837438940";

struct Setup {
    _tmp: tempfile::TempDir,
    root: PathBuf,
    jar: PathBuf,
    config: WorkerConfig,
}

fn setup(scenario: &str) -> Setup {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().to_path_buf();
    let jar = root.join("worker.jar");
    fs::write(&jar, format!("{scenario}\n")).unwrap();
    let config = WorkerConfig::new(FAKE_WORKER, &jar, root.join("errors"));
    Setup { _tmp: tmp, root, jar, config }
}

fn quick() -> ClientTimings {
    ClientTimings {
        poll_interval: Duration::from_millis(10),
        inactivity_timeout: Duration::from_millis(300),
        cancel_grace: Duration::from_millis(300),
    }
}

fn pw(s: &str) -> Secret {
    Secret::from_string(s.to_string())
}

fn side(jar: &Path, suffix: &str) -> PathBuf {
    let mut name = jar.as_os_str().to_owned();
    name.push(".");
    name.push(suffix);
    PathBuf::from(name)
}

fn heartbeat(jar: &Path) -> u64 {
    fs::read_to_string(side(jar, "alive")).ok().and_then(|s| s.trim().parse().ok()).unwrap_or(0)
}

/// True if the process behind `jar` stopped writing its heartbeat.
fn heartbeat_stopped(jar: &Path) -> bool {
    let a = heartbeat(jar);
    thread::sleep(Duration::from_millis(400));
    heartbeat(jar) == a
}

fn wait_for(limit: Duration, mut f: impl FnMut() -> bool) -> bool {
    let start = Instant::now();
    while start.elapsed() < limit {
        if f() {
            return true;
        }
        thread::sleep(Duration::from_millis(50));
    }
    f()
}

fn tree(
    engine: &mut WorkerEngine,
    f: impl FnOnce(&mut WorkerEngine, &mut dyn FnMut(TreeEntry), &mut Vec<Progress>) -> lockwell_core::LwResult<TreeSummary>,
) -> (lockwell_core::LwResult<TreeSummary>, Vec<TreeEntry>, Vec<Progress>) {
    let mut entries = Vec::new();
    let mut progress = Vec::new();
    let r = f(engine, &mut |e| entries.push(e), &mut progress);
    (r, entries, progress)
}

struct VecSink<'a>(&'a mut Vec<Progress>);

impl lockwell_core::ProgressSink for VecSink<'_> {
    fn report(&mut self, p: Progress) {
        self.0.push(p);
    }
}

#[test]
fn full_flow_against_fake_worker() {
    let s = setup("normal");
    let mut engine = WorkerEngine::spawn(&s.config).unwrap();
    assert_eq!(engine.info().protocol_version, 1);
    assert_eq!(engine.info().engine, "cryptomator-v8");
    assert_eq!(engine.info().capabilities.mount_providers, vec!["FakeFs".to_string()]);
    assert!(s.root.join("errors").is_dir(), "the crash file directory is created");

    // The exact argument array: hardening flags, then -jar <jar>. No password anywhere.
    let args_line = wait_for(Duration::from_secs(5), || engine.stderr_tail().contains("ARGS "));
    assert!(args_line);
    let tail = engine.stderr_tail();
    let args_text = tail.lines().find(|l| l.starts_with("ARGS ")).unwrap().trim_start_matches("ARGS ");
    let args: Vec<&str> = args_text.split('|').collect();
    let expected: Vec<String> = s.config.jvm_args().unwrap().into_iter().map(|a| a.into_string().unwrap()).collect();
    assert_eq!(args, expected);

    assert_eq!(
        engine.authenticate(&s.root.join("v"), &pw("nope")).unwrap_err().code,
        ErrorCode::AuthFailedOrKeyMetadataInvalid
    );
    let h = engine.authenticate(&s.root.join("v"), &pw("correct horse")).unwrap();
    assert_eq!(h.engine_vault_id().to_canonical(), VAULT_ID);
    assert!(!engine.stderr_tail().contains("correct horse"));

    let cancel = CancelToken::new();
    let src = s.root.join("src");
    let (r, entries, progress) = tree(&mut engine, |e, on, p| e.import_tree(&h, &src, on, &mut VecSink(p), &cancel));
    assert_eq!(r.unwrap(), TreeSummary { files: 1, dirs: 1, bytes: 5 });
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[1].path, "docs/a.txt");
    assert_eq!(entries[1].mtime_ms, Some(1_700_000_000_000));
    assert_eq!(
        entries[1].sha256.map(hex::encode).as_deref(),
        Some("2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824")
    );
    assert_eq!(progress.len(), 1);
    assert_eq!(progress[0].bytes_total, 5);

    let (r, entries, _) = tree(&mut engine, |e, on, p| e.list_tree(&h, true, on, &mut VecSink(p), &cancel));
    assert_eq!(r.unwrap().files, 1);
    assert_eq!(entries.last().unwrap().kind, TreeEntryKind::Symlink);
    let (r, entries, _) = tree(&mut engine, |e, on, _| e.list_tree(&h, false, on, &mut NoProgress, &cancel));
    r.unwrap();
    assert!(entries.iter().all(|e| e.sha256.is_none()));
    let dest = s.root.join("out");
    let (r, _, _) = tree(&mut engine, |e, on, _| e.export_tree(&h, &dest, on, &mut NoProgress, &cancel));
    r.unwrap();

    let op = OperationId::new_random();
    engine.rewrap_stage(&s.root.join("v"), op, &pw("old"), &pw("new")).unwrap();
    engine.rewrap_commit(&s.root.join("v"), op, &pw("new")).unwrap();
    assert!(engine.rewrap_finish(&s.root.join("v"), op, &pw("new"), &pw("old")).unwrap());
    engine.rewrap_abort(&s.root.join("v"), op).unwrap();
    assert_eq!(
        engine.rewrap_stage(Path::new("relative"), op, &pw("a"), &pw("b")).unwrap_err().code,
        ErrorCode::PathUnsafe
    );

    let target = MountTarget::Directory(s.root.join("mnt"));
    let m = engine.mount(&h, &target, AccessMode::ReadWrite, "Personal").unwrap();
    assert_eq!(m.mount_point, s.root.join("mnt"));
    assert_eq!(m.provider, "FakeFs");
    assert!(engine.mount_possibly_active());
    assert_eq!(engine.unmount(&h).unwrap(), CloseReport::Clean);
    assert!(!engine.mount_possibly_active());
    engine.close(h).unwrap();
    assert_eq!(engine.hello().unwrap().engine_version, "fake 1");

    let pid = engine.process_id();
    assert!(pid > 0);
    Box::new(engine).shutdown().unwrap();
}

/// The worker's environment is an allow-list (`WORKER_ENV` in worker.rs): the variables cargo
/// sets for this test never reach it, the search path does.
#[test]
fn the_worker_starts_with_an_allow_listed_environment() {
    let s = setup("normal");
    let mut engine = WorkerEngine::spawn(&s.config).unwrap();
    engine.hello().unwrap();
    let names: Vec<String> =
        fs::read_to_string(side(&s.jar, "env")).unwrap().lines().filter(|l| !l.is_empty()).map(String::from).collect();
    assert!(std::env::var_os("CARGO_PKG_NAME").is_some(), "cargo sets it for the test");
    for name in &names {
        assert!(!name.starts_with("CARGO") && !name.starts_with("RUST"), "{name} reached the worker");
        assert!(!name.starts_with("JAVA") && !name.starts_with("_JAVA") && !name.starts_with("JDK_"), "{name}");
        assert!(!name.starts_with("LD_") && !name.starts_with("DYLD_") && name != "CLASSPATH", "{name}");
    }
    if std::env::var_os("PATH").is_some() {
        assert!(names.iter().any(|n| n.eq_ignore_ascii_case("PATH")), "the search path is kept: {names:?}");
    }
    Box::new(engine).shutdown().unwrap();
}

#[test]
fn close_of_mounted_handle_is_refused_locally() {
    let s = setup("normal");
    let mut engine = WorkerEngine::spawn(&s.config).unwrap();
    let h = engine.authenticate(&s.root.join("v"), &pw("correct horse")).unwrap();
    engine.mount(&h, &MountTarget::Directory(s.root.join("mnt")), AccessMode::ReadOnly, "P").unwrap();
    assert_eq!(engine.close(h).unwrap_err().code, ErrorCode::ItemBusy);
    assert!(engine.mount_possibly_active());
    assert_eq!(engine.client_state(), ClientState::Ready);
}

#[test]
fn second_mount_keeps_the_first_mount_counted() {
    let s = setup("normal");
    let mut engine = WorkerEngine::spawn(&s.config).unwrap();
    let h = engine.authenticate(&s.root.join("v"), &pw("correct horse")).unwrap();
    let target = MountTarget::Directory(s.root.join("mnt"));
    engine.mount(&h, &target, AccessMode::ReadWrite, "Personal").unwrap();
    // A second mount is ITEM_BUSY, and the engine still knows a mount exists, so it never
    // kills the worker while the first mount serves files.
    assert_eq!(engine.mount(&h, &target, AccessMode::ReadWrite, "Personal").unwrap_err().code, ErrorCode::ItemBusy);
    assert!(engine.mount_possibly_active());
    assert_eq!(engine.client_state(), ClientState::Ready);
    // A volume name the worker would refuse never leaves the client.
    assert_eq!(
        engine.mount(&h, &target, AccessMode::ReadWrite, "a,allow_other").unwrap_err().code,
        ErrorCode::InvalidSelection
    );
    assert!(engine.mount_possibly_active());
    assert_eq!(engine.unmount(&h).unwrap(), CloseReport::Clean);
    assert!(!engine.mount_possibly_active());
    engine.close(h).unwrap();
    Box::new(engine).shutdown().unwrap();
}

#[test]
fn handle_from_another_engine_is_refused() {
    let s = setup("normal");
    let mut a = WorkerEngine::spawn(&s.config).unwrap();
    let mut b = WorkerEngine::spawn(&s.config).unwrap();
    let h = a.authenticate(&s.root.join("v"), &pw("correct horse")).unwrap();
    assert_eq!(b.unmount(&h).unwrap_err().code, ErrorCode::Internal);
    assert_eq!(b.client_state(), ClientState::Ready, "nothing was sent");
}

#[test]
fn protocol_version_mismatch_is_unsupported_format() {
    let s = setup("version2");
    let err = WorkerEngine::spawn(&s.config).err().unwrap();
    assert_eq!(err.code, ErrorCode::UnsupportedFormat);
}

/// Descriptors only ever name `cryptomator-v8`, and the recovery runbook relies on that format.
/// A worker that announces another vault format (a wrong jar, for example) must be refused
/// before it can create or open anything.
#[test]
fn worker_with_another_engine_format_is_unsupported_format() {
    let s = setup("other-engine");
    let err = WorkerEngine::spawn(&s.config).err().expect("a worker for another vault format is refused");
    assert_eq!(err.code, ErrorCode::UnsupportedFormat);
}

#[test]
fn missing_runtime_is_dependency_missing() {
    let s = setup("normal");
    let mut cfg = s.config.clone();
    cfg.java = s.root.join("no-such-java.exe");
    let err = WorkerEngine::spawn(&cfg).err().unwrap();
    assert_eq!(err.code, ErrorCode::DependencyMissing);
}

/// Windows `java.exe` reads its own location and its arguments in the ANSI code page, so a
/// runtime or jar under a path with a character outside it can't start. The start is
/// refused up front with a clear DEPENDENCY_MISSING. With the UTF-8 code page (65001) every
/// path fits and the worker starts.
#[cfg(windows)]
#[test]
fn runtime_or_jar_outside_the_ansi_code_page_is_dependency_missing() {
    // SAFETY: GetACP takes no arguments and only reads process state.
    let utf8 = unsafe { windows_sys::Win32::Globalization::GetACP() } == 65001;
    let s = setup("normal");
    // A padlock emoji isn't in any ANSI code page other than UTF-8.
    let odd = s.root.join("Tresor \u{1F512}");
    fs::create_dir(&odd).unwrap();
    let odd_jar = odd.join("worker.jar");
    fs::copy(&s.jar, &odd_jar).unwrap();
    let odd_java = odd.join("java.exe");
    fs::copy(FAKE_WORKER, &odd_java).unwrap();

    let cases = [(PathBuf::from(FAKE_WORKER), odd_jar, "engine worker"), (odd_java, s.jar.clone(), "Java runtime")];
    for (java, jar, what) in cases {
        let mut cfg = s.config.clone();
        cfg.java = java;
        cfg.jar = jar;
        match WorkerEngine::spawn(&cfg) {
            Ok(engine) => {
                assert!(utf8, "the {what} path doesn't fit the ANSI code page, so the start must be refused");
                Box::new(engine).shutdown().unwrap();
            }
            Err(e) => {
                assert!(!utf8, "{:?}: {}", e.code, e.message);
                assert_eq!(e.code, ErrorCode::DependencyMissing, "{}", e.message);
                assert!(e.message.contains(what), "{}", e.message);
                assert!(e.message.contains("ASCII"), "{}", e.message);
                assert!(!e.message.contains("Tresor"), "the message doesn't repeat the path: {}", e.message);
            }
        }
    }
}

#[test]
fn worker_that_exits_at_once_is_dependency_missing() {
    let s = setup("exit-at-start");
    let started = Instant::now();
    let err = WorkerEngine::spawn(&s.config).err().unwrap();
    assert_eq!(err.code, ErrorCode::DependencyMissing);
    assert!(started.elapsed() < Duration::from_secs(10), "an exited worker never makes spawn hang");
}

/// A JVM that hangs before it answers the first `hello` must not hold the start for the
/// 5 minute operation timeout. After the start timeout the worker is killed and the start
/// fails with DEPENDENCY_MISSING.
#[test]
fn worker_that_hangs_before_hello_is_killed_after_the_start_timeout() {
    let s = setup("hang-at-start");
    assert_eq!(s.config.start_timeout, Duration::from_secs(30), "the default start timeout");
    let mut cfg = s.config.clone();
    cfg.start_timeout = Duration::from_millis(500);
    assert_eq!(cfg.op_inactivity_timeout, Duration::from_secs(300), "operation timings stay long");
    let (tx, rx) = std::sync::mpsc::channel();
    let started = Instant::now();
    thread::spawn(move || {
        let outcome = WorkerEngine::spawn(&cfg).err().map(|e| (e.code, e.message));
        let _ = tx.send(outcome);
    });
    let outcome = rx
        .recv_timeout(Duration::from_secs(15))
        .expect("spawn gives up soon after the start timeout, not after the operation timeout");
    let waited = started.elapsed();
    let (code, message) = outcome.expect("a worker that never answers hello is refused");
    assert_eq!(code, ErrorCode::DependencyMissing);
    assert!(message.contains("didn't answer"), "{message}");
    assert!(waited >= Duration::from_millis(500), "{waited:?}");
    assert!(heartbeat(&s.jar) > 0, "the worker process ran");
    assert!(heartbeat_stopped(&s.jar), "the hung worker was killed");
}

#[test]
fn stderr_is_kept_in_a_bounded_ring() {
    let s = setup("noisy-stderr");
    let engine = WorkerEngine::spawn(&s.config).unwrap();
    assert!(wait_for(Duration::from_secs(5), || engine.stderr_tail().contains("END-MARKER")));
    let tail = engine.stderr_tail();
    assert!(tail.len() <= 64 * 1024);
    assert!(tail.trim_end().ends_with("END-MARKER"));
    assert!(!tail.contains("ARGS "), "the oldest output was dropped");
}

#[test]
fn crash_during_import_is_write_outcome_unknown() {
    let s = setup("crash-on-import");
    let mut engine = WorkerEngine::spawn(&s.config).unwrap();
    let h = engine.authenticate(&s.root.join("v"), &pw("correct horse")).unwrap();
    let src = s.root.join("src");
    let (r, _, _) = tree(&mut engine, |e, on, _| e.import_tree(&h, &src, on, &mut NoProgress, &CancelToken::new()));
    let err = r.unwrap_err();
    assert_eq!(err.code, ErrorCode::WriteOutcomeUnknown);
    assert!(err.message.contains("exit"), "{}", err.message);
    assert_eq!(engine.client_state(), ClientState::Exited);
    assert_eq!(engine.hello().unwrap_err().code, ErrorCode::Internal);
    Box::new(engine).shutdown().unwrap();
}

#[test]
fn stalled_import_is_cancelled_then_killed() {
    let s = setup("hang-on-import");
    let mut engine = WorkerEngine::spawn_with_timings(&s.config, quick()).unwrap();
    let h = engine.authenticate(&s.root.join("v"), &pw("correct horse")).unwrap();
    let src = s.root.join("src");
    let started = Instant::now();
    let (r, _, _) = tree(&mut engine, |e, on, _| e.import_tree(&h, &src, on, &mut NoProgress, &CancelToken::new()));
    assert_eq!(r.unwrap_err().code, ErrorCode::WriteOutcomeUnknown);
    assert!(started.elapsed() >= Duration::from_millis(600));
    assert!(started.elapsed() < Duration::from_secs(10));
    assert_eq!(engine.client_state(), ClientState::Unresponsive);
    assert!(
        wait_for(Duration::from_secs(5), || engine.stderr_tail().contains("CANCEL target=")),
        "one cancel was sent before giving up"
    );
    assert!(heartbeat_stopped(&s.jar), "the stalled worker was killed");
}

#[test]
fn stalled_list_is_network_unavailable() {
    let s = setup("hang-on-list");
    let mut engine = WorkerEngine::spawn_with_timings(&s.config, quick()).unwrap();
    let h = engine.authenticate(&s.root.join("v"), &pw("correct horse")).unwrap();
    let (r, _, _) = tree(&mut engine, |e, on, _| e.list_tree(&h, true, on, &mut NoProgress, &CancelToken::new()));
    assert_eq!(r.unwrap_err().code, ErrorCode::NetworkUnavailable);
}

#[test]
fn cancel_token_cancels_running_import() {
    let s = setup("slow-import");
    let mut engine = WorkerEngine::spawn(&s.config).unwrap();
    let h = engine.authenticate(&s.root.join("v"), &pw("correct horse")).unwrap();
    let cancel = CancelToken::new();
    let remote = cancel.clone();
    let t = thread::spawn(move || {
        thread::sleep(Duration::from_millis(200));
        remote.cancel();
    });
    let src = s.root.join("src");
    let mut ticks = 0;
    let (r, _, _) = tree(&mut engine, |e, on, _| e.import_tree(&h, &src, on, &mut |_p: Progress| ticks += 1, &cancel));
    t.join().unwrap();
    assert_eq!(r.unwrap_err().code, ErrorCode::Cancelled);
    assert!(ticks > 0);
    assert_eq!(engine.client_state(), ClientState::Ready);
    engine.hello().unwrap();
    Box::new(engine).shutdown().unwrap();
}

#[test]
fn malformed_line_breaks_and_kills_worker() {
    let s = setup("bad-line-on-list");
    let mut engine = WorkerEngine::spawn(&s.config).unwrap();
    let h = engine.authenticate(&s.root.join("v"), &pw("correct horse")).unwrap();
    let (r, _, _) = tree(&mut engine, |e, on, _| e.list_tree(&h, false, on, &mut NoProgress, &CancelToken::new()));
    assert_eq!(r.unwrap_err().code, ErrorCode::Internal);
    assert_eq!(engine.client_state(), ClientState::Broken);
    assert_eq!(engine.hello().unwrap_err().code, ErrorCode::Internal);
}

#[test]
fn summary_that_disagrees_with_entries_fails_closed() {
    let s = setup("summary-mismatch");
    let mut engine = WorkerEngine::spawn(&s.config).unwrap();
    let h = engine.authenticate(&s.root.join("v"), &pw("correct horse")).unwrap();
    let src = s.root.join("src");
    let (r, _, _) = tree(&mut engine, |e, on, _| e.import_tree(&h, &src, on, &mut NoProgress, &CancelToken::new()));
    assert_eq!(r.unwrap_err().code, ErrorCode::Internal);
    assert_eq!(engine.client_state(), ClientState::Broken);
}

#[test]
fn drop_with_active_mount_leaves_worker_running() {
    let s = setup("sticky-mount");
    let mut engine = WorkerEngine::spawn(&s.config).unwrap();
    let h = engine.authenticate(&s.root.join("v"), &pw("correct horse")).unwrap();
    engine.mount(&h, &MountTarget::Directory(s.root.join("mnt")), AccessMode::ReadWrite, "Personal").unwrap();
    #[cfg(unix)]
    let pid = engine.process_id() as libc::pid_t;
    let started = Instant::now();
    drop(engine);
    let waited = started.elapsed();
    assert!(waited >= Duration::from_secs(4), "drop waited for a graceful exit ({waited:?})");
    assert!(!heartbeat_stopped(&s.jar), "the worker serving a mount wasn't killed");
    assert!(
        wait_for(Duration::from_secs(8), || side(&s.jar, "graceful").exists()),
        "the worker finished its graceful unmount and exited by itself"
    );
    // Audit 2026-12-09: once it exits it's waited for, so no zombie stays behind.
    #[cfg(unix)]
    {
        // SAFETY: signal 0 only checks whether the process, a zombie included, still exists.
        let gone = || unsafe { libc::kill(pid, 0) } != 0;
        assert!(wait_for(Duration::from_secs(5), gone), "the exited worker was reaped");
    }
}

/// Audit 2026-12-09 finding 10: after a package upgrade replaced the running program, Linux
/// names it `<path> (deleted)`. Lockwell still finds the folder it was installed in, where
/// the new version's runtime and worker are, and knows it was replaced.
#[cfg(target_os = "linux")]
#[test]
fn a_program_replaced_while_it_runs_still_finds_its_folder() {
    let s = setup("replace-self");
    let program = s.root.join("installed").join("lockwell");
    fs::create_dir_all(program.parent().unwrap()).unwrap();
    fs::copy(FAKE_WORKER, &program).unwrap();
    let program = fs::canonicalize(&program).unwrap();
    let status = std::process::Command::new(&program).arg("-jar").arg(&s.jar).status().unwrap();
    assert!(status.success(), "{status:?}");
    let report = fs::read_to_string(side(&s.jar, "program")).unwrap();
    assert_eq!(report, format!("{}\ntrue\n", program.display()));
}

#[test]
fn drop_without_mount_kills_a_stuck_worker() {
    let s = setup("ignore-eof");
    let engine = WorkerEngine::spawn(&s.config).unwrap();
    assert!(wait_for(Duration::from_secs(5), || heartbeat(&s.jar) > 0));
    let started = Instant::now();
    drop(engine);
    let waited = started.elapsed();
    assert!(waited >= Duration::from_secs(4) && waited < Duration::from_secs(10), "{waited:?}");
    assert!(heartbeat_stopped(&s.jar), "the stuck worker was killed");
}

#[test]
fn drop_of_idle_worker_is_quick() {
    let s = setup("normal");
    let engine = WorkerEngine::spawn(&s.config).unwrap();
    let started = Instant::now();
    drop(engine);
    assert!(started.elapsed() < Duration::from_secs(3), "closing stdin makes the worker exit");
}

// ---------------------------------------------------------------- single files (protocol 4.11, 4.14 to 4.16)

const DOC: &str = r#"{"schemaVersion":1,"kind":"file","primaryName":"Passport.pdf","createdAtUnix":1733300000}"#;

#[test]
fn single_file_operations_against_fake_worker() {
    let s = setup("normal");
    let mut engine = WorkerEngine::spawn(&s.config).unwrap();
    let caps = engine.info().capabilities.clone();
    assert!(caps.import_file && caps.export_file && caps.metadata && caps.mount_root);
    let h = engine.authenticate(&s.root.join("v"), &pw("correct horse")).unwrap();
    let cancel = CancelToken::new();

    let mut progress = Vec::new();
    let entry = engine
        .import_file(&h, &s.root.join("Passport.pdf"), "content/Passport.pdf", &mut VecSink(&mut progress), &cancel)
        .unwrap();
    assert_eq!(entry.path, "content/Passport.pdf");
    assert_eq!((entry.kind, entry.size, entry.mtime_ms), (TreeEntryKind::File, 5, Some(1_700_000_000_000)));
    assert_eq!(
        entry.sha256.map(hex::encode).as_deref(),
        Some("2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824")
    );
    assert_eq!(progress.len(), 1);
    assert_eq!(progress[0].phase, ProgressPhase::Encrypting);
    let entry = engine
        .export_file(&h, "content/Passport.pdf", &s.root.join("out.pdf"), &mut VecSink(&mut progress), &cancel)
        .unwrap();
    assert_eq!(entry.path, "content/Passport.pdf");
    assert_eq!(progress.last().unwrap().phase, ProgressPhase::Decrypting);

    assert_eq!(engine.read_metadata(&h, ITEM_METADATA_PATH).unwrap(), None);
    engine.write_metadata(&h, ITEM_METADATA_PATH, DOC).unwrap();
    assert_eq!(engine.read_metadata(&h, ITEM_METADATA_PATH).unwrap().as_deref(), Some(DOC));

    // Refused before anything is sent. The client stays usable.
    let source = s.root.join("Passport.pdf");
    let code = |r: lockwell_core::LwResult<TreeEntry>| r.unwrap_err().code;
    assert_eq!(code(engine.import_file(&h, &source, "../x", &mut NoProgress, &cancel)), ErrorCode::PathUnsafe);
    assert_eq!(code(engine.import_file(&h, &source, "content/a:b", &mut NoProgress, &cancel)), ErrorCode::PathUnsafe);
    assert_eq!(
        code(engine.import_file(&h, Path::new("rel.pdf"), "content/x", &mut NoProgress, &cancel)),
        ErrorCode::PathUnsafe
    );
    assert_eq!(
        code(engine.export_file(&h, "a//b", &s.root.join("o"), &mut NoProgress, &cancel)),
        ErrorCode::PathUnsafe
    );
    assert_eq!(code(engine.export_file(&h, "a", Path::new("rel"), &mut NoProgress, &cancel)), ErrorCode::PathUnsafe);
    assert_eq!(engine.write_metadata(&h, "content/item.json", DOC).unwrap_err().code, ErrorCode::PathUnsafe);
    assert_eq!(engine.write_metadata(&h, ITEM_METADATA_PATH, "[1]").unwrap_err().code, ErrorCode::Internal);
    assert_eq!(engine.read_metadata(&h, ".lockwell").unwrap_err().code, ErrorCode::PathUnsafe);
    assert_eq!(engine.client_state(), ClientState::Ready);

    // The mount root reaches the worker. A clean refusal leaves nothing counted as mounted.
    let target = MountTarget::Directory(s.root.join("mnt"));
    assert_eq!(
        engine.mount_with_root(&h, &target, AccessMode::ReadWrite, "Personal", Some("../x")).unwrap_err().code,
        ErrorCode::PathUnsafe
    );
    assert_eq!(
        engine.mount_with_root(&h, &target, AccessMode::ReadWrite, "Personal", Some("missing")).unwrap_err().code,
        ErrorCode::PayloadMissing
    );
    assert!(!engine.mount_possibly_active());
    engine.mount_with_root(&h, &target, AccessMode::ReadWrite, "Personal", Some("content")).unwrap();
    assert!(engine.mount_possibly_active());
    assert!(wait_for(Duration::from_secs(5), || engine.stderr_tail().contains("MOUNT root=\"content\"")));
    assert_eq!(engine.unmount(&h).unwrap(), CloseReport::Clean);
    engine.mount_with_root(&h, &target, AccessMode::ReadWrite, "Personal", None).unwrap();
    assert!(wait_for(Duration::from_secs(5), || engine.stderr_tail().contains("MOUNT root=none")));
    assert_eq!(engine.unmount(&h).unwrap(), CloseReport::Clean);
    assert!(!engine.stderr_tail().contains("Passport"), "metadata and inner paths never reach stderr");
    engine.close(h).unwrap();
    Box::new(engine).shutdown().unwrap();
}

#[test]
fn a_worker_without_single_file_support_is_dependency_missing() {
    let s = setup("old-worker");
    let mut engine = WorkerEngine::spawn(&s.config).unwrap();
    let h = engine.authenticate(&s.root.join("v"), &pw("correct horse")).unwrap();
    let cancel = CancelToken::new();
    let source = s.root.join("Passport.pdf");
    assert_eq!(
        engine.import_file(&h, &source, "content/x", &mut NoProgress, &cancel).unwrap_err().code,
        ErrorCode::DependencyMissing
    );
    assert_eq!(
        engine.export_file(&h, "content/x", &s.root.join("o"), &mut NoProgress, &cancel).unwrap_err().code,
        ErrorCode::DependencyMissing
    );
    assert_eq!(engine.write_metadata(&h, ITEM_METADATA_PATH, DOC).unwrap_err().code, ErrorCode::DependencyMissing);
    assert_eq!(engine.read_metadata(&h, ITEM_METADATA_PATH).unwrap_err().code, ErrorCode::DependencyMissing);
    let target = MountTarget::Directory(s.root.join("mnt"));
    assert_eq!(
        engine.mount_with_root(&h, &target, AccessMode::ReadWrite, "P", Some("content")).unwrap_err().code,
        ErrorCode::DependencyMissing
    );
    assert!(!engine.mount_possibly_active());
    // A whole-vault mount still works.
    engine.mount_with_root(&h, &target, AccessMode::ReadWrite, "P", None).unwrap();
    assert_eq!(engine.unmount(&h).unwrap(), CloseReport::Clean);
    assert_eq!(engine.client_state(), ClientState::Ready);
}

#[test]
fn a_wrong_or_second_file_entry_breaks_the_worker() {
    for scenario in ["wrong-file-entry", "two-file-entries"] {
        let s = setup(scenario);
        let mut engine = WorkerEngine::spawn(&s.config).unwrap();
        let h = engine.authenticate(&s.root.join("v"), &pw("correct horse")).unwrap();
        let r = engine.import_file(&h, &s.root.join("P.pdf"), "content/P.pdf", &mut NoProgress, &CancelToken::new());
        // The copy may have reached the vault: the outcome is unknown, never a clean failure.
        assert_eq!(r.unwrap_err().code, ErrorCode::WriteOutcomeUnknown, "{scenario}");
        assert_eq!(engine.client_state(), ClientState::Broken, "{scenario}");
        assert_eq!(engine.hello().unwrap_err().code, ErrorCode::Internal, "{scenario}");
    }
}

#[test]
fn a_metadata_document_that_breaks_the_rule_is_unsupported_format() {
    let s = setup("bad-metadata");
    let mut engine = WorkerEngine::spawn(&s.config).unwrap();
    let h = engine.authenticate(&s.root.join("v"), &pw("correct horse")).unwrap();
    assert_eq!(engine.read_metadata(&h, ITEM_METADATA_PATH).unwrap_err().code, ErrorCode::UnsupportedFormat);
    assert_eq!(engine.client_state(), ClientState::Ready);
}

/// Protocol section 4.11: `failedWrites` and `mounted` come through, and a worker from before
/// them reads as no failed writes.
#[test]
fn failed_writes_and_the_mount_state_come_through() {
    let s = setup("lost-writes");
    let mut engine = WorkerEngine::spawn(&s.config).unwrap();
    assert!(engine.info().capabilities.failed_writes);
    let h = engine.authenticate(&s.root.join("v"), &pw("correct horse")).unwrap();
    engine.mount(&h, &MountTarget::Directory(s.root.join("mnt")), AccessMode::ReadWrite, "Personal").unwrap();
    assert_eq!(engine.mount_activity(&h).unwrap().failed_writes, 2);
    let outcome = engine.unmount_outcome(&h).unwrap();
    assert_eq!(outcome, UnmountOutcome { report: CloseReport::Clean, mounted: Some(false), failed_writes: 2 });
    assert!(!outcome.gone_uncertain());
    assert!(!engine.mount_possibly_active());
    engine.close(h).unwrap();
    Box::new(engine).shutdown().unwrap();

    let s = setup("normal");
    let mut engine = WorkerEngine::spawn(&s.config).unwrap();
    let h = engine.authenticate(&s.root.join("v"), &pw("correct horse")).unwrap();
    engine.mount(&h, &MountTarget::Directory(s.root.join("mnt")), AccessMode::ReadWrite, "Personal").unwrap();
    assert_eq!(
        engine.unmount_outcome(&h).unwrap(),
        UnmountOutcome { report: CloseReport::Clean, mounted: Some(false), failed_writes: 0 }
    );
    engine.close(h).unwrap();
    Box::new(engine).shutdown().unwrap();
}

/// A mount that ended with an uncertain answer isn't counted as mounted any more: the handle
/// can be closed, and nothing keeps the worker alive for a mount that's gone. Its shutdown
/// still says the write state is unknown.
#[test]
fn a_mount_that_ended_uncertain_isnt_counted_as_mounted() {
    let s = setup("vanished");
    let mut engine = WorkerEngine::spawn(&s.config).unwrap();
    let h = engine.authenticate(&s.root.join("v"), &pw("correct horse")).unwrap();
    engine.mount(&h, &MountTarget::Directory(s.root.join("mnt")), AccessMode::ReadWrite, "Personal").unwrap();
    assert!(engine.mount_possibly_active());
    let outcome = engine.unmount_outcome(&h).unwrap();
    assert_eq!(outcome, UnmountOutcome { report: CloseReport::Uncertain, mounted: Some(false), failed_writes: 0 });
    assert!(outcome.gone_uncertain());
    assert!(!engine.mount_possibly_active());
    engine.close(h).unwrap();
    assert_eq!(Box::new(engine).shutdown().unwrap_err().code, ErrorCode::WriteOutcomeUnknown);
}

/// Protocol section 4.19: the switch reaches the worker for a mounted handle, a handle that
/// isn't mounted is refused, and a worker without the switch is refused locally.
#[test]
fn a_mount_is_switched_to_read_only_through_the_worker() {
    let s = setup("normal");
    let mut engine = WorkerEngine::spawn(&s.config).unwrap();
    assert!(engine.info().capabilities.read_only_switch);
    let h = engine.authenticate(&s.root.join("v"), &pw("correct horse")).unwrap();
    assert_eq!(engine.set_read_only(&h).unwrap_err().code, ErrorCode::InvalidSelection, "nothing is mounted");
    engine.mount(&h, &MountTarget::Directory(s.root.join("mnt")), AccessMode::ReadWrite, "Personal").unwrap();
    engine.set_read_only(&h).unwrap();
    assert!(wait_for(Duration::from_secs(5), || engine.stderr_tail().contains("READ-ONLY handle=")));
    assert_eq!(engine.unmount(&h).unwrap(), CloseReport::Clean);
    engine.close(h).unwrap();
    Box::new(engine).shutdown().unwrap();

    let s = setup("old-worker");
    let mut engine = WorkerEngine::spawn(&s.config).unwrap();
    let h = engine.authenticate(&s.root.join("v"), &pw("correct horse")).unwrap();
    engine.mount(&h, &MountTarget::Directory(s.root.join("mnt")), AccessMode::ReadWrite, "Personal").unwrap();
    assert_eq!(engine.set_read_only(&h).unwrap_err().code, ErrorCode::DependencyMissing);
    assert!(!engine.stderr_tail().contains("READ-ONLY"), "never sent");
    assert_eq!(engine.unmount(&h).unwrap(), CloseReport::Clean);
}

/// Unix: the termination signals that logout and shutdown send to every process don't stop
/// a worker, so the controller can still lock its items through it. It still ends when its
/// stdin closes.
#[cfg(unix)]
#[test]
fn termination_signals_dont_stop_a_worker() {
    let s = setup("normal");
    let mut engine = WorkerEngine::spawn(&s.config).unwrap();
    let pid = engine.process_id() as libc::pid_t;
    for signal in [libc::SIGTERM, libc::SIGHUP, libc::SIGINT] {
        // SAFETY: a plain signal to the child this test started, which is still running.
        assert_eq!(unsafe { libc::kill(pid, signal) }, 0);
    }
    thread::sleep(Duration::from_millis(300));
    assert!(!engine.has_exited(), "the worker ignored the signals");
    assert!(engine.hello().is_ok(), "and still answers");
    Box::new(engine).shutdown().unwrap();
}

/// Unix: every worker leads a process group of its own, so Ctrl-C or a hang-up in the terminal
/// that started the controller doesn't reach the workers that serve mounts.
#[cfg(unix)]
#[test]
fn workers_run_in_a_process_group_of_their_own() {
    let s = setup("normal");
    let engine = WorkerEngine::spawn(&s.config).unwrap();
    let pid = engine.process_id();
    assert_eq!(process_group(pid), pid, "the worker leads its own group");
    assert_ne!(process_group(std::process::id()), pid);
    Box::new(engine).shutdown().unwrap();
}

/// The process group of `pid`: field 5 of `/proc/<pid>/stat` on Linux, `ps` elsewhere.
#[cfg(unix)]
fn process_group(pid: u32) -> u32 {
    if let Ok(stat) = fs::read_to_string(format!("/proc/{pid}/stat")) {
        // The name in field 2 is in parentheses and may hold spaces.
        let rest = &stat[stat.rfind(')').unwrap() + 2..];
        return rest.split(' ').nth(2).unwrap().parse().unwrap();
    }
    let out = std::process::Command::new("/bin/ps").args(["-o", "pgid=", "-p", &pid.to_string()]).output().unwrap();
    String::from_utf8(out.stdout).unwrap().trim().parse().unwrap()
}
