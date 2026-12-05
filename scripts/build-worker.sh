#!/usr/bin/env bash
# Builds the Lockwell Java engine worker jar with Maven.
#
# Runs "mvn -B -ntp verify" (or "package -DskipTests" with --skip-tests) in
# engine/cryptomator-worker and checks that target/lockwell-worker.jar
# exists afterwards.
#
# JDK selection, first match wins:
#   1. the newest portable JDK 25 in ~/.jdks (jdk-25*, macOS layout Contents/Home too)
#   2. JAVA_HOME
# The chosen JDK must be version 25 or later. The JAVA_HOME change only applies to this
# script's process.
#
# Usage:
#   bash scripts/build-worker.sh [--skip-tests] [--offline] [--worker-dir DIR]
#
# Exit status: 0 on success, Maven's exit status if Maven fails, 2 on setup problems.
# Works on Linux, macOS and Git Bash on Windows.

set -euo pipefail

usage() {
  sed -n '2,18p' "$0" | sed 's/^# \{0,1\}//'
}

die() {
  echo "build-worker: $*" >&2
  exit 2
}

repo=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
worker_dir="$repo/engine/cryptomator-worker"
jar_name="lockwell-worker.jar"
skip_tests=0
offline=0

while [ $# -gt 0 ]; do
  case "$1" in
    --skip-tests) skip_tests=1 ;;
    --offline) offline=1 ;;
    --worker-dir)
      [ $# -ge 2 ] || die "--worker-dir needs a folder"
      worker_dir=$2
      shift
      ;;
    -h | --help)
      usage
      exit 0
      ;;
    *) die "unknown option: $1 (try --help)" ;;
  esac
  shift
done

[ -f "$worker_dir/pom.xml" ] || die "no pom.xml in $worker_dir"
worker_dir=$(cd "$worker_dir" && pwd)

java_in() {
  local c
  for c in "$1/bin/java" "$1/bin/java.exe"; do
    if [ -f "$c" ]; then
      printf '%s\n' "$c"
      return 0
    fi
  done
  return 1
}

jdk_major() {
  if [ -f "$1/release" ]; then
    sed -n 's/^JAVA_VERSION="\([0-9][0-9]*\).*/\1/p' "$1/release" | head -n 1
  fi
}

jdk=""
if [ -d "$HOME/.jdks" ]; then
  # Names look like jdk-25.0.5.1+2, sorted numerically on each dot field.
  while IFS= read -r name; do
    for home in "$HOME/.jdks/$name" "$HOME/.jdks/$name/Contents/Home"; do
      if java_in "$home" >/dev/null; then
        jdk=$home
      fi
    done
  done < <(ls -1 "$HOME/.jdks" 2>/dev/null | grep '^jdk-25' | sort -t. -k1,1 -k2,2n -k3,3n -k4,4n || true)
fi
if [ -z "$jdk" ] && [ -n "${JAVA_HOME:-}" ]; then
  jdk=$JAVA_HOME
fi
[ -n "$jdk" ] || die "no JDK found. Install a JDK 25 into $HOME/.jdks or set JAVA_HOME."
java_in "$jdk" >/dev/null || die "$jdk has no bin/java"
major=$(jdk_major "$jdk")
[ -n "$major" ] || die "can't read the Java version from $jdk/release"
[ "$major" -ge 25 ] || die "$jdk is JDK $major. The worker needs JDK 25 or later."

command -v mvn >/dev/null 2>&1 || die "Maven (mvn) isn't on PATH"

mvn_args=(-B -ntp)
if [ "$offline" = 1 ]; then mvn_args+=(-o); fi
if [ "$skip_tests" = 1 ]; then
  mvn_args+=(package -DskipTests)
else
  mvn_args+=(verify)
fi

echo "Worker project: $worker_dir"
echo "JDK:            $jdk (Java $major)"
echo "Maven:          $(command -v mvn) ${mvn_args[*]}"

export JAVA_HOME=$jdk
export PATH="$jdk/bin:$PATH"
status=0
(cd "$worker_dir" && mvn "${mvn_args[@]}") || status=$?
if [ "$status" -ne 0 ]; then
  echo "build-worker: Maven failed with exit status $status" >&2
  exit "$status"
fi

jar="$worker_dir/target/$jar_name"
[ -f "$jar" ] || die "Maven finished but $jar is missing"
if command -v sha256sum >/dev/null 2>&1; then
  hash=$(sha256sum "$jar" | cut -d' ' -f1)
else
  hash=$(shasum -a 256 "$jar" | cut -d' ' -f1)
fi
echo
echo "Worker jar: $jar"
echo "SHA-256:    $hash"
echo "Use it in tests with:  . scripts/dev-env.sh"
