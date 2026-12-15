#!/usr/bin/env bash
# Builds the Lockwell Java engine worker jar with Maven.
#
# Runs "mvn -B -ntp verify" (or "package -DskipTests" with --skip-tests) in
# engine/cryptomator-worker and checks that target/lockwell-worker.jar
# exists afterwards.
#
# Every Maven artifact the build resolves (dependencies, plugins and their POMs) must
# match its SHA-256 in engine/cryptomator-worker/.mvn/checksums/checksums.sha256, or
# the build fails. Maven's resolver checks it ("trusted checksums"), also for files
# already in ~/.m2. The options are in .mvn/maven.config next to it, which every mvn in
# that folder reads (Maven 3.9.2 or later), so this script, build-worker.ps1 and mvn on
# its own check the same. After a version change, --update-pins runs "verify" with all
# tests and then the SBOM goal, and adds what they resolve to the file (see
# docs/dev-setup.md, section 2b).
#
# --sbom builds nothing: it writes the worker's CycloneDX SBOM to target/bom.json with
# the cyclonedx-maven-plugin version pinned in pom.xml, checked against the same pins.
#
# JDK selection, first match wins:
#   1. the newest portable JDK 25 in ~/.jdks (jdk-25*, macOS layout Contents/Home too)
#   2. JAVA_HOME
# The chosen JDK must be version 25 or later. The JAVA_HOME change only applies to this
# script's process.
#
# Usage:
#   bash scripts/build-worker.sh [--skip-tests] [--offline] [--update-pins] [--sbom] [--worker-dir DIR]
#
# Exit status: 0 on success, Maven's exit status if Maven fails, 2 on setup problems.
# Works on Linux, macOS and Git Bash on Windows.

set -euo pipefail

usage() {
  sed -n '2,30p' "$0" | sed 's/^# \{0,1\}//'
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
update_pins=0
sbom=0

while [ $# -gt 0 ]; do
  case "$1" in
    --skip-tests) skip_tests=1 ;;
    --offline) offline=1 ;;
    --update-pins) update_pins=1 ;;
    --sbom) sbom=1 ;;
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

if [ "$update_pins" = 1 ] && [ "$skip_tests" = 1 ]; then
  die "--update-pins needs the tests: they resolve the test plugins' own artifacts"
fi
if [ "$sbom" = 1 ] && { [ "$update_pins" = 1 ] || [ "$skip_tests" = 1 ]; }; then
  die "--sbom builds nothing, so it takes neither --update-pins nor --skip-tests"
fi

# The options that make Maven check the pins. Without this file nothing is checked.
[ -f "$worker_dir/.mvn/maven.config" ] || die "no $worker_dir/.mvn/maven.config, so nothing would be checked"
pins_dir="$worker_dir/.mvn/checksums"
pins_file="$pins_dir/checksums.sha256"
# Classes of its own, never the ones an editor compiled into target/classes (see pom.xml).
mvn_args=(-B -ntp -Dworker.classes=script-classes)
if [ "$update_pins" = 1 ]; then
  # Record mode adds to the file instead of checking. Maven 3.9 and 3.10 resolve a few
  # different plugin POMs, so the file holds what both need.
  mkdir -p "$pins_dir"
  mvn_args+=(-Daether.artifactResolver.postProcessor.trustedChecksums.record=true)
else
  [ -f "$pins_file" ] || die "no pinned checksums in $pins_file (see --update-pins)"
fi
if [ "$offline" = 1 ]; then mvn_args+=(-o); fi
# The version comes from pluginManagement in pom.xml. The plugin also asks the resolver for the
# worker's own POM, which no repository holds. It then warns "Unable to create Maven project" and
# uses the POM it has.
sbom_goal=(org.cyclonedx:cyclonedx-maven-plugin:makeBom -DoutputFormat=json)
if [ "$sbom" = 1 ]; then
  build_goal=("${sbom_goal[@]}")
elif [ "$skip_tests" = 1 ]; then
  build_goal=(package -DskipTests)
elif [ "$update_pins" = 1 ]; then
  # "clean" is only there to be recorded, for a developer's "mvn clean verify". It deletes nothing.
  build_goal=(clean verify -Dmaven.clean.skip=true)
else
  build_goal=(verify)
fi

echo "Worker project: $worker_dir"
echo "JDK:            $jdk (Java $major)"
echo "Maven:          $(command -v mvn) ${mvn_args[*]} ${build_goal[*]}"

export JAVA_HOME=$jdk
export PATH="$jdk/bin:$PATH"
status=0
(cd "$worker_dir" && mvn "${mvn_args[@]}" "${build_goal[@]}") || status=$?
if [ "$status" -ne 0 ]; then
  echo "build-worker: Maven failed with exit status $status" >&2
  exit "$status"
fi
if [ "$update_pins" = 1 ]; then
  # CI's SBOM job resolves the CycloneDX plugin and what it brings, so record those too.
  (cd "$worker_dir" && mvn "${mvn_args[@]}" "${sbom_goal[@]}") || status=$?
  if [ "$status" -ne 0 ]; then
    echo "build-worker: Maven failed with exit status $status while recording the SBOM plugin" >&2
    exit "$status"
  fi
fi

if [ "$update_pins" = 1 ]; then
  [ -s "$pins_file" ] || die "Maven recorded no checksums in $pins_file"
  # Record mode takes the worker's own POM from the project when the SBOM plugin asks for it.
  # Its hash changes with every edit of pom.xml, so it's never pinned.
  # One line per artifact, sorted, so a change shows as a small diff. A checkout on Windows
  # has CRLF line endings and Maven adds lines without, so all of them are dropped first.
  tr -d '\r' < "$pins_file" | grep -v ' dev/lockwell/lockwell-worker/' | LC_ALL=C sort -u -k2 > "$pins_file.tmp" || true
  mv "$pins_file.tmp" "$pins_file"
  echo "Pinned $(wc -l < "$pins_file" | tr -d ' ') artifacts in $pins_file"
fi

if [ "$sbom" = 1 ]; then
  bom="$worker_dir/target/bom.json"
  [ -s "$bom" ] || die "Maven finished but $bom is missing"
  echo
  echo "SBOM: $bom"
  exit 0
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
