#!/usr/bin/env bash
# Run from Bash on macOS and Linux, or Git Bash on Windows.
set -euo pipefail

usage() {
  echo 'Usage: bash scripts/test-and-build.sh [--require-mount]'
  echo 'Run the worker, frontend, Rust and fixture tests, then build the debug apps.'
  echo 'Use --require-mount to fail if the mount tests cannot run.'
}

die() {
  echo "test-and-build: $*" >&2
  exit 2
}

require_mount=${LOCKWELL_EXPECT_MOUNT:-0}
while [ "$#" -gt 0 ]; do
  case "$1" in
    --require-mount) require_mount=1 ;;
    -h | --help) usage; exit 0 ;;
    *) die "unknown option: $1 (try --help)" ;;
  esac
  shift
done

case "$(uname -s)" in
  Darwin | Linux) python=python3 ;;
  MINGW* | MSYS*)
    python=python
    if [ -n "${JAVA_HOME:-}" ]; then
      JAVA_HOME=$(cygpath -u "$JAVA_HOME")
      export JAVA_HOME
    fi
    ;;
  *) die 'use Bash on macOS or Linux, or Git Bash on Windows' ;;
esac
command -v "$python" >/dev/null || die "$python is not on PATH"
command -v npm >/dev/null || die 'npm is not on PATH'

cd "$(dirname "${BASH_SOURCE[0]}")/.."
export LOCKWELL_REQUIRE_WORKER=1
export LOCKWELL_EXPECT_MOUNT="$require_mount"

echo 'Building and testing the Java worker'
bash scripts/build-worker.sh
. scripts/dev-env.sh
command -v cargo >/dev/null || die 'cargo is not on PATH'

mount_available=$("$python" -I scripts/worker_hello.py --expect-mount "$LOCKWELL_JAVA" "$LOCKWELL_WORKER_JAR")
mount_available=${mount_available%$'\r'}
case "$mount_available" in
  0)
    [ "$require_mount" != 1 ] || die 'the worker found no mount provider'
    echo 'The worker found no mount provider. Running the tests for that setup.'
    ;;
  1) echo 'The worker found a mount provider. Running real vault mount tests.' ;;
  *) die "unexpected mount probe result: $mount_available" ;;
esac
export LOCKWELL_EXPECT_MOUNT="$mount_available"
export LOCKWELL_EXPECT_STORAGE_MOUNT="${LOCKWELL_EXPECT_STORAGE_MOUNT:-$require_mount}"

echo 'Building and testing the desktop frontend'
npm --prefix apps/desktop ci
npm --prefix apps/desktop run build
npm --prefix apps/desktop test

echo 'Testing the Rust workspace and fixture generator'
cargo test --workspace --all-features --locked --no-fail-fast
"$python" -B -m unittest discover -s tests/fixtures -v

echo 'Building the debug launcher and desktop app'
cargo build --locked -p lockwell-launcher -p lockwell-desktop
