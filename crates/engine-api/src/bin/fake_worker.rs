//! Test stand-in for the Java worker. Built only with the `mock` feature.
//!
//! It's started exactly like `java`: hardening flags, then `-jar <file>`. The "jar" is a
//! text file whose first line names the scenario to play. Side files next to it
//! (`<file>.alive`, `<file>.graceful`, `<file>.env` with the names of its environment
//! variables) let tests observe the process from outside.
//!
//! Scenarios: `normal`, `version2`, `other-engine`, `exit-at-start`, `hang-at-start`, `noisy-stderr`,
//! `crash-on-import`, `hang-on-import`, `hang-on-list`, `slow-import`, `bad-line-on-list`,
//! `summary-mismatch`, `sticky-mount`, `ignore-eof`, `old-worker` (no single file capabilities),
//! `wrong-file-entry`, `two-file-entries`, `bad-metadata`, `lost-writes` (2 failed writes),
//! `vanished` (the mount ends with an uncertain answer), `replace-self` (plays an upgrade that
//! replaces the running program, writes what [`lockwell_engine_api::program_path`] and
//! [`lockwell_engine_api::program_replaced`] say to `<file>.program`, and exits).

use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::thread;
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use sha2::{Digest, Sha256};

const HANDLE: &str = "0123456789abcdef0123456789abcdef";
const VAULT_ID: &str = "b5d77645-c6e4-4b1a-9b75-292837438940";
const PASSWORD: &str = "correct horse";

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    eprintln!("ARGS {}", args.join("|"));
    let jar = match args.iter().position(|a| a == "-jar").and_then(|i| args.get(i + 1)) {
        Some(p) => PathBuf::from(p),
        None => {
            eprintln!("no -jar argument");
            std::process::exit(9);
        }
    };
    let scenario = std::fs::read_to_string(&jar).unwrap_or_default().lines().next().unwrap_or("").trim().to_string();
    eprintln!("SCENARIO {scenario}");
    // The names of the environment variables it was started with, 1 per line, for tests.
    let names: Vec<String> = std::env::vars_os().map(|(name, _)| name.to_string_lossy().into_owned()).collect();
    let _ = std::fs::write(side_file(&jar, "env"), names.join("\n"));
    if scenario == "exit-at-start" {
        std::process::exit(1);
    }
    if scenario == "replace-self" {
        replace_self(&jar);
        std::process::exit(0);
    }
    if scenario == "hang-at-start" {
        // Like a JVM that hangs before it reads its first request: stdin is never read and
        // nothing is ever answered. The heartbeat shows whether the process still runs.
        start_heartbeat(&jar);
        thread::sleep(Duration::from_secs(60));
        std::process::exit(0);
    }
    if scenario == "noisy-stderr" {
        let noise = vec![b'n'; 100 * 1024];
        let mut err = io::stderr().lock();
        let _ = err.write_all(&noise);
        let _ = err.write_all(b"\nEND-MARKER\n");
        let _ = err.flush();
    }
    if scenario == "hang-on-import" || scenario == "ignore-eof" || scenario == "sticky-mount" {
        start_heartbeat(&jar);
    }

    let (tx, rx) = mpsc::channel::<Value>();
    thread::spawn(move || {
        let stdin = io::stdin();
        for line in stdin.lock().lines() {
            let Ok(line) = line else { break };
            match serde_json::from_str::<Value>(&line) {
                Ok(v) => {
                    if tx.send(v).is_err() {
                        break;
                    }
                }
                Err(_) => {
                    eprintln!("bad request line");
                    std::process::exit(2);
                }
            }
        }
    });

    let mut worker = Worker { scenario, jar, mounted: false, metadata: None };
    loop {
        match rx.recv() {
            Ok(req) => worker.handle(&req, &rx),
            Err(_) => worker.on_eof(),
        }
    }
}

fn start_heartbeat(jar: &Path) {
    let path = side_file(jar, "alive");
    thread::spawn(move || {
        let mut n: u64 = 0;
        loop {
            n += 1;
            let _ = std::fs::write(&path, n.to_string());
            thread::sleep(Duration::from_millis(50));
        }
    });
}

/// A package upgrade while the program runs: a new copy is renamed over it. Then what Lockwell
/// would make of its own path.
fn replace_self(jar: &Path) {
    let me = std::env::current_exe().expect("the program's own path");
    let new = me.with_file_name("replacement");
    std::fs::copy(&me, &new).expect("a copy of the program");
    std::fs::rename(&new, &me).expect("the copy replaces the program");
    let path = match lockwell_engine_api::program_path() {
        Ok(path) => path.display().to_string(),
        Err(error) => format!("error {:?}", error.kind()),
    };
    let report = format!("{path}\n{}\n", lockwell_engine_api::program_replaced());
    let _ = std::fs::write(side_file(jar, "program"), report);
}

fn side_file(jar: &Path, suffix: &str) -> PathBuf {
    let mut name = jar.as_os_str().to_owned();
    name.push(".");
    name.push(suffix);
    PathBuf::from(name)
}

fn send(v: Value) {
    let mut out = io::stdout().lock();
    let mut line = serde_json::to_vec(&v).unwrap();
    line.push(b'\n');
    let _ = out.write_all(&line);
    let _ = out.flush();
}

fn ok(id: &Value, result: Value) {
    send(json!({"v":1,"id":id,"ok":true,"result":result}));
}

fn err(id: &Value, code: &str, message: &str) {
    send(json!({"v":1,"id":id,"ok":false,"error":{"code":code,"message":message}}));
}

fn hex_sha(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

struct Worker {
    scenario: String,
    jar: PathBuf,
    mounted: bool,
    metadata: Option<String>,
}

impl Worker {
    fn handle(&mut self, req: &Value, rx: &Receiver<Value>) {
        let id = &req["id"];
        let op = req["op"].as_str().unwrap_or("");
        match op {
            "hello" => {
                let version = if self.scenario == "version2" { 2 } else { 1 };
                let engine = if self.scenario == "other-engine" {
                    "other-format-v1"
                } else {
                    "cryptomator-v8"
                };
                let files = self.scenario != "old-worker";
                ok(
                    id,
                    json!({"protocolVersion":version,"engine":engine,"engineVersion":"fake 1","javaVersion":"0",
                           "capabilities":{"initialize":true,"authenticate":true,"importTree":true,"listTree":true,
                                           "exportTree":true,"rewrap":true,"importFile":files,"exportFile":files,
                                           "metadata":files,"mountRoot":files,"mountActivity":files,
                                           "failedWrites":files,"readOnlySwitch":files,"mount":true,
                                           "mountProviders":["FakeFs"]}}),
                );
            }
            "initialize" => {
                if !req["vaultDir"].as_str().is_some_and(|p| Path::new(p).is_absolute()) {
                    return err(id, "PATH_UNSAFE", "relative path");
                }
                ok(id, json!({"engineVaultId": VAULT_ID}));
            }
            "authenticate" => {
                if req["password"].as_str() == Some(PASSWORD) {
                    ok(id, json!({"handle": HANDLE, "engineVaultId": VAULT_ID}));
                } else {
                    err(id, "AUTH_FAILED_OR_KEY_METADATA_INVALID", "wrong password or damaged key file");
                }
            }
            "importTree" | "exportTree" => self.tree(req, rx, false),
            "importFile" | "exportFile" => self.file(req),
            "writeMetadata" => {
                self.metadata = req["json"].as_str().map(str::to_string);
                ok(id, json!({}));
            }
            "readMetadata" => {
                if self.scenario == "bad-metadata" {
                    ok(id, json!({"json": "[1,2]"}));
                } else {
                    ok(id, json!({"json": self.metadata}));
                }
            }
            "listTree" => self.tree(req, rx, true),
            "close" => {
                if self.mounted {
                    err(id, "ITEM_BUSY", "mounted");
                } else {
                    ok(id, json!({}));
                }
            }
            "mount" => {
                if self.mounted {
                    // Like the real worker.
                    err(id, "ITEM_BUSY", "handle is already mounted");
                } else if req["root"] == "missing" {
                    err(id, "PAYLOAD_MISSING", "the mount root is missing from the vault");
                } else {
                    self.mounted = true;
                    // The root it was asked for goes to stderr, so tests can see what was sent.
                    eprintln!("MOUNT root={}", req.get("root").map_or("none".to_string(), Value::to_string));
                    ok(id, json!({"mountPoint": req["mountPoint"], "provider": "FakeFs"}));
                }
            }
            "unmount" => {
                self.mounted = false;
                match self.scenario.as_str() {
                    "lost-writes" => ok(id, json!({"status":"clean","mounted":false,"failedWrites":2})),
                    "vanished" => ok(id, json!({"status":"uncertain","mounted":false,"failedWrites":0})),
                    // An old worker's answer.
                    _ => ok(id, json!({"status":"clean"})),
                }
            }
            "mountActivity" => {
                if self.mounted {
                    let failed = if self.scenario == "lost-writes" { 2 } else { 0 };
                    ok(id, json!({"openHandles":0,"idleMillis":10,"failedWrites":failed}));
                } else {
                    err(id, "INVALID_SELECTION", "handle isn't mounted");
                }
            }
            "setReadOnly" => {
                if self.mounted {
                    // What was switched goes to stderr, so tests can see it reached the worker.
                    eprintln!("READ-ONLY handle={}", req["handle"]);
                    ok(id, json!({}));
                } else {
                    err(id, "INVALID_SELECTION", "handle isn't mounted");
                }
            }
            "rewrapStage" | "rewrapCommit" | "rewrapAbort" => ok(id, json!({})),
            "rewrapFinish" => ok(id, json!({"oldPasswordRejected": true})),
            "cancel" => ok(id, json!({})),
            "shutdown" => {
                if self.scenario == "vanished" {
                    // Like the worker: everything is closed, nothing is left to retry.
                    err(
                        id,
                        "WRITE_OUTCOME_UNKNOWN",
                        "a mount ended, but not every change could be confirmed on storage",
                    );
                } else {
                    ok(id, json!({}));
                }
                std::process::exit(0);
            }
            _ => err(id, "PROTOCOL", "unknown op"),
        }
    }

    fn tree(&mut self, req: &Value, rx: &Receiver<Value>, is_list: bool) {
        let id = &req["id"];
        let op = req["op"].as_str().unwrap_or("");
        match (self.scenario.as_str(), op) {
            ("crash-on-import", "importTree") => {
                eprintln!("simulated crash");
                std::process::exit(3);
            }
            ("hang-on-import", "importTree") | ("hang-on-list", "listTree") => hang(rx),
            ("bad-line-on-list", "listTree") => {
                let mut out = io::stdout().lock();
                let _ = out.write_all(b"this isn't json\n");
                let _ = out.flush();
                return;
            }
            ("slow-import", "importTree") => return slow(id, rx),
            _ => {}
        }
        send(json!({"v":1,"id":id,"event":"progress","filesDone":0,"filesTotal":1,"bytesDone":0,"bytesTotal":5}));
        send(json!({"v":1,"id":id,"event":"entry","path":"docs","kind":"dir","mtimeMs":1_700_000_000_000_i64}));
        let hashes = !is_list || req["hashes"].as_bool() == Some(true);
        let mut file = json!({"v":1,"id":id,"event":"entry","path":"docs/a.txt","kind":"file","size":5,"mtimeMs":1_700_000_000_000_i64});
        if hashes {
            file["sha256"] = json!(hex_sha(b"hello"));
        }
        send(file);
        if is_list {
            send(json!({"v":1,"id":id,"event":"entry","path":"odd","kind":"symlink","size":0}));
        }
        let files = if self.scenario == "summary-mismatch" {
            2
        } else {
            1
        };
        ok(id, json!({"files":files,"dirs":1,"bytes":5}));
    }

    /// `importFile` and `exportFile`: one entry for the requested path with the hash of
    /// `hello`, unless the scenario breaks the contract.
    fn file(&mut self, req: &Value) {
        let id = &req["id"];
        let path = req.get("destPath").or_else(|| req.get("srcPath")).and_then(Value::as_str).unwrap_or("").to_string();
        send(json!({"v":1,"id":id,"event":"progress","filesDone":0,"filesTotal":1,"bytesDone":0,"bytesTotal":5}));
        let reported = if self.scenario == "wrong-file-entry" {
            "content/other.txt".to_string()
        } else {
            path
        };
        let entry = json!({"v":1,"id":id,"event":"entry","path":reported,"kind":"file","size":5,
                           "mtimeMs":1_700_000_000_000_i64,"sha256":hex_sha(b"hello")});
        send(entry.clone());
        if self.scenario == "two-file-entries" {
            send(entry);
        }
        ok(id, json!({"files":1,"dirs":0,"bytes":5}));
    }

    fn on_eof(&mut self) -> ! {
        match self.scenario.as_str() {
            "sticky-mount" if self.mounted => {
                // Keep "retrying" the graceful unmount for a while, then succeed and exit.
                thread::sleep(Duration::from_millis(7000));
                let _ = std::fs::write(side_file(&self.jar, "graceful"), b"done");
                std::process::exit(0);
            }
            "ignore-eof" | "hang-on-import" | "hang-on-list" => {
                // A stuck worker: it never exits by itself within any test's lifetime.
                thread::sleep(Duration::from_secs(60));
                std::process::exit(0);
            }
            _ => std::process::exit(0),
        }
    }
}

/// Never answer. Report every cancel request on stderr.
fn hang(rx: &Receiver<Value>) -> ! {
    let start = Instant::now();
    loop {
        match rx.recv_timeout(Duration::from_millis(100)) {
            Ok(req) if req["op"] == "cancel" => eprintln!("CANCEL target={}", req["target"]),
            Ok(_) => {}
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => {
                thread::sleep(Duration::from_secs(60));
                std::process::exit(0);
            }
        }
        if start.elapsed() > Duration::from_secs(60) {
            std::process::exit(0);
        }
    }
}

/// Emit progress until cancelled, then answer the cancel and end with CANCELLED.
fn slow(id: &Value, rx: &Receiver<Value>) {
    let start = Instant::now();
    let mut n = 0u64;
    loop {
        send(json!({"v":1,"id":id,"event":"progress","filesDone":n,"filesTotal":0,"bytesDone":0,"bytesTotal":0}));
        n += 1;
        match rx.recv_timeout(Duration::from_millis(20)) {
            Ok(req) if req["op"] == "cancel" && req["target"] == *id => {
                ok(&req["id"], json!({}));
                err(id, "CANCELLED", "cancelled by request");
                return;
            }
            Ok(req) => err(&req["id"], "PROTOCOL", "busy"),
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => std::process::exit(0),
        }
        if start.elapsed() > Duration::from_secs(20) {
            ok(id, json!({"files":0,"dirs":0,"bytes":0}));
            return;
        }
    }
}
