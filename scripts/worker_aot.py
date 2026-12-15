#!/usr/bin/env python3
"""Build the Lockwell engine worker's startup cache (a Java ahead-of-time cache).

Java normally loads and links the worker's classes from the jar every time it starts, which
costs about half a second on each lock and unlock. An ahead-of-time cache holds them already
loaded and linked. This script records a short training run of the worker and then has Java
build the cache from it:

    python scripts/worker_aot.py JAVA JAR CACHE

JAVA is the bundled runtime's java launcher, JAR the worker jar and CACHE the file to write. It
must be the jar's name with ".aot" (lockwell-worker.aot next to lockwell-worker.jar): the Rust
client passes -XX:AOTCache for that file only, when it's there.

Run it on the files that get installed, in their final layout: Java uses a cache only with the
exact runtime and jar it was made from, and checks their size and modification time. Moving the
whole folder is fine, and the installers keep modification times. When the cache doesn't match,
Java says so on stderr and starts without it, so a stale cache only costs speed.

The training run creates 2 vaults in a temporary folder with synthetic files only, copies them
in and out, and removes everything afterwards. Nothing is mounted, so the classes for mounts
aren't in the cache. The script then checks that Java accepts the new cache.

Exit status: 0 when the cache was written and accepted, 1 otherwise.
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading

TIMEOUT_SECONDS = 300

# Lockwell's JVM options (WorkerConfig::jvm_args in crates/engine-api/src/worker.rs), without
# the 2 crash file paths, which differ for every user. Java refuses a cache made with other
# module or garbage collector options, so they must match: a test in worker.rs checks that
# every option there is here.
FLAGS = [
    "-XX:+DisableAttachMechanism",
    "-XX:-CreateCoredumpOnCrash",
    "-XX:+DisplayVMOutputToStderr",
    "-Xlog:disable",
    "-Xlog:all=warning:stderr",
    "-Xmx512m",
    "-Xss2m",
    "-XX:+UseSerialGC",
    "--enable-native-access=ALL-UNNAMED",
    "-Dfile.encoding=UTF-8",
    "-Dstdout.encoding=UTF-8",
]
if os.name != "nt":
    FLAGS.append("-Xrs")

# Variables that would add options of their own. The Rust client removes them too.
DROPPED = ("JAVA_TOOL_OPTIONS", "_JAVA_OPTIONS", "JDK_JAVA_OPTIONS", "CLASSPATH", "_JAVA_SPLASH_FILE")


def java_env() -> dict:
    env = {k: v for k, v in os.environ.items() if k.upper() not in DROPPED}
    if os.name != "nt":
        env["LC_ALL"] = "C.UTF-8"
    return env


def run_java(java: str, jar: str, extra: list, log: str, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL):
    """Starts the worker with Lockwell's options. Its stderr goes to `log`, never to a pipe
    nobody reads: Java writes a warning for each class it can't cache, enough to fill one."""
    with open(log, "ab") as err:
        return subprocess.Popen([java, *FLAGS, *extra, "-jar", jar], stdin=stdin, stdout=stdout, stderr=err,
                                env=java_env())


class Session:
    """One worker process driven over its protocol (docs/engine-worker-protocol.md)."""

    def __init__(self, proc: subprocess.Popen):
        self.proc = proc
        self.next_id = 0
        self.timer = threading.Timer(TIMEOUT_SECONDS, proc.kill)
        self.timer.start()

    def call(self, op: str, **fields) -> dict:
        self.next_id += 1
        request = {"v": 1, "id": self.next_id, "op": op, **fields}
        self.proc.stdin.write((json.dumps(request) + "\n").encode("utf-8"))
        self.proc.stdin.flush()
        while True:
            line = self.proc.stdout.readline()
            if not line:
                raise RuntimeError(f"the worker stopped during {op}")
            reply = json.loads(line)
            if reply.get("id") != self.next_id or "event" in reply:
                continue
            if reply.get("ok") is not True:
                raise RuntimeError(f"{op} failed: {reply.get('error')}")
            return reply.get("result", {})

    def finish(self) -> None:
        self.proc.stdin.write(b'{"v":1,"id":999999,"op":"shutdown"}\n')
        self.proc.stdin.close()
        self.proc.wait()
        self.timer.cancel()


def train(java: str, jar: str, work: str, extra: list, log: str) -> None:
    """The work of a lock, a check, a restore and a protected file, on synthetic data."""
    source = os.path.join(work, "Sample")
    for i in range(24):
        folder = os.path.join(source, f"folder {i % 4}")
        os.makedirs(folder, exist_ok=True)
        with open(os.path.join(folder, f"file {i}.bin"), "wb") as f:
            f.write(os.urandom(4096 if i % 3 else 300_000))
    single = os.path.join(work, "Single.txt")
    with open(single, "wb") as f:
        f.write(b"a protected file\n")
    password = "training password, not a secret"
    proc = run_java(java, jar, extra, log, stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    session = Session(proc)
    try:
        session.call("hello")
        folder_vault = os.path.join(work, "folder-vault")
        session.call("initialize", vaultDir=folder_vault, password=password)
        handle = session.call("authenticate", vaultDir=folder_vault, password=password)["handle"]
        session.call("importTree", handle=handle, sourceRoot=source)
        session.call("listTree", handle=handle, hashes=True)
        session.call("auditVault", handle=handle)
        session.call("exportTree", handle=handle, destRoot=os.path.join(work, "Restored"))
        session.call("close", handle=handle)
        file_vault = os.path.join(work, "file-vault")
        session.call("initialize", vaultDir=file_vault, password=password)
        handle = session.call("authenticate", vaultDir=file_vault, password=password)["handle"]
        item = {"schemaVersion": 1, "kind": "file", "primaryName": "Single.txt", "createdAtUnix": 1733300000}
        session.call("writeMetadata", handle=handle, path=".lockwell/item.json", json=json.dumps(item))
        session.call("importFile", handle=handle, sourceFile=single, destPath="content/Single.txt")
        session.call("readMetadata", handle=handle, path=".lockwell/item.json")
        session.call("listTree", handle=handle, hashes=True)
        session.call("exportFile", handle=handle, srcPath="content/Single.txt",
                     destFile=os.path.join(work, "Single restored.txt"))
        session.call("close", handle=handle)
        session.finish()
    except BaseException:
        proc.kill()
        proc.wait()
        session.timer.cancel()
        raise
    if proc.returncode != 0:
        raise RuntimeError(f"the worker exited with status {proc.returncode}")


def build(java: str, jar: str, cache: str) -> None:
    if os.path.splitext(cache)[0] != os.path.splitext(jar)[0] or not cache.endswith(".aot"):
        raise RuntimeError("CACHE must be the jar's path with .aot instead of .jar")
    work = tempfile.mkdtemp(prefix="lockwell-aot-")
    log = os.path.join(work, "java.log")
    config = os.path.join(work, "worker.aotconf")
    try:
        if os.path.exists(cache):
            os.remove(cache)
        train(java, jar, os.path.join(work, "record"), ["-XX:AOTMode=record", f"-XX:AOTConfiguration={config}"], log)
        create = run_java(java, jar, ["-XX:AOTMode=create", f"-XX:AOTConfiguration={config}", f"-XX:AOTCache={cache}"],
                          log)
        if create.wait(TIMEOUT_SECONDS) != 0 or not os.path.isfile(cache):
            raise RuntimeError("Java couldn't build the cache")
        # With AOTMode=on, Java refuses to start unless it can use the cache.
        train(java, jar, os.path.join(work, "check"), ["-XX:AOTMode=on", f"-XX:AOTCache={cache}"], log)
    except BaseException:
        if os.path.exists(cache):
            os.remove(cache)
        with open(log, "rb") as f:
            lines = [line for line in f.read().decode("utf-8", "replace").splitlines() if "Skipping" not in line]
        sys.stderr.write("\n".join(lines[-20:]) + "\n")
        raise
    finally:
        shutil.rmtree(work, ignore_errors=True)


def main() -> int:
    if len(sys.argv) != 4:
        print(__doc__.strip().splitlines()[0], file=sys.stderr)
        print("usage: python scripts/worker_aot.py JAVA JAR CACHE", file=sys.stderr)
        return 1
    java, jar, cache = sys.argv[1:]
    try:
        build(java, jar, cache)
    except (OSError, RuntimeError, ValueError, subprocess.TimeoutExpired) as e:
        print(f"worker_aot: {e}", file=sys.stderr)
        return 1
    print(f"Worker startup cache: {cache} ({os.path.getsize(cache) // (1024 * 1024)} MiB)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
