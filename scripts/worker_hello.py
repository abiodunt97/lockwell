#!/usr/bin/env python3
"""Ask the Lockwell engine worker what it can do on this machine.

Starts the worker jar, sends a protocol `hello` request, prints the reply and asks the
worker to shut down. Nothing else is sent, so no vault is touched and nothing is mounted.

Usage:
    python scripts/worker_hello.py JAVA JAR
    python scripts/worker_hello.py --expect-mount JAVA JAR

JAVA is the java launcher and JAR the worker jar, both as native paths. With
--expect-mount the script prints only 1 when the worker found a local mount provider and
0 when it didn't, the value LOCKWELL_EXPECT_MOUNT needs for the real-worker tests.

Exit status: 0 on success, 1 when the worker didn't answer within the time limit or
answered with something other than a successful hello.
"""

import argparse
import json
import subprocess
import sys
import threading

TIMEOUT_SECONDS = 120


def ask_hello(java: str, jar: str) -> dict:
    # Argument list, no shell. The worker gets no arguments of its own.
    proc = subprocess.Popen(
        [java, "-jar", jar],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
    )
    timer = threading.Timer(TIMEOUT_SECONDS, proc.kill)
    timer.start()
    try:
        # stdin stays open until the reply is read: on end of input the worker drops
        # requests that haven't started yet.
        proc.stdin.write(b'{"v":1,"id":1,"op":"hello"}\n')
        proc.stdin.flush()
        line = proc.stdout.readline()
        if not line:
            proc.kill()
            proc.wait()
            raise RuntimeError("the worker exited or timed out without answering hello")
        proc.stdin.write(b'{"v":1,"id":2,"op":"shutdown"}\n')
        proc.stdin.close()
        proc.wait()
    finally:
        timer.cancel()
    reply = json.loads(line)
    if reply.get("id") != 1 or reply.get("ok") is not True:
        raise RuntimeError(f"unexpected hello reply: {line.decode('utf-8', 'replace').strip()}")
    return reply["result"]


def main() -> int:
    parser = argparse.ArgumentParser(description="Ask the Lockwell engine worker for its hello reply.")
    parser.add_argument("--expect-mount", action="store_true", help="print 1 or 0 for LOCKWELL_EXPECT_MOUNT")
    parser.add_argument("java", help="java launcher (native path)")
    parser.add_argument("jar", help="worker jar (native path)")
    args = parser.parse_args()
    try:
        result = ask_hello(args.java, args.jar)
    except (OSError, ValueError, KeyError, RuntimeError) as e:
        print(f"worker_hello: {e}", file=sys.stderr)
        return 1
    if args.expect_mount:
        print(1 if result["capabilities"]["mount"] else 0)
    else:
        print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
