# Lockwell development environment for bash, zsh and other POSIX shells.
#
# Source this file, so the changes stay in your shell:
#
#     . scripts/dev-env.sh
#     LOCKWELL_REQUIRE_WORKER=1 . scripts/dev-env.sh   # tests fail instead of skipping
#
# It does 4 things, for the current shell only:
#   1. Puts Cargo (CARGO_HOME/bin, default ~/.cargo/bin) on PATH.
#   2. Sets JAVA_HOME to the newest portable JDK 25 in ~/.jdks (jdk-25*) when one is
#      there, and puts its bin folder on PATH. Otherwise it keeps an existing JAVA_HOME.
#   3. Sets LOCKWELL_JAVA to that JDK's java executable.
#   4. Sets LOCKWELL_WORKER_JAR to
#      engine/cryptomator-worker/target/lockwell-worker.jar.
#
# It never writes files, installs anything or changes user or system settings. Works on
# Linux, macOS and Git Bash on Windows. Helper variables start with _lw_ and are removed
# at the end.

if [ -n "${BASH_VERSION:-}" ] && [ "${BASH_SOURCE:-$0}" = "$0" ]; then
  echo "dev-env.sh: source this file instead of running it:  . scripts/dev-env.sh" >&2
  exit 1
fi

_lw_src=""
if [ -n "${BASH_VERSION:-}" ]; then
  _lw_src=$BASH_SOURCE
elif [ -n "${ZSH_VERSION:-}" ]; then
  eval '_lw_src=${(%):-%x}'
fi
if [ -n "$_lw_src" ]; then
  _lw_repo=$(cd "$(dirname "$_lw_src")/.." && pwd)
elif [ -f "./scripts/dev-env.sh" ]; then
  _lw_repo=$(pwd)
else
  echo "dev-env.sh: source it from the repository root, or use bash or zsh" >&2
  unset _lw_src
  return 1 2>/dev/null || exit 1
fi

_lw_windows=0
case "$(uname -s 2>/dev/null)" in
  MINGW* | MSYS* | CYGWIN*) _lw_windows=1 ;;
esac

_lw_path_front() {
  case ":$PATH:" in
    *":$1:"*) ;;
    *) PATH="$1:$PATH" ;;
  esac
}

# Prints the java executable inside a JDK folder, or nothing.
_lw_java_in() {
  for _lw_c in "$1/bin/java" "$1/bin/java.exe"; do
    if [ -f "$_lw_c" ]; then
      printf '%s\n' "$_lw_c"
      return 0
    fi
  done
  return 1
}

# Prints the major version from a JDK's release file (JAVA_VERSION="25.0.5.1"), or nothing.
_lw_jdk_major() {
  if [ -f "$1/release" ]; then
    sed -n 's/^JAVA_VERSION="\([0-9][0-9]*\).*/\1/p' "$1/release" | head -n 1
  fi
}

# 1. Cargo
_lw_cargo_bin="${CARGO_HOME:-$HOME/.cargo}/bin"
if [ -d "$_lw_cargo_bin" ]; then
  _lw_path_front "$_lw_cargo_bin"
else
  echo "warning: Cargo not found at $_lw_cargo_bin. Install Rust with rustup first." >&2
fi

# 2. JDK 25. Names look like jdk-25.0.5.1+2, sorted numerically on each dot field.
# macOS JDKs keep their home in Contents/Home.
_lw_jdk=""
if [ -d "$HOME/.jdks" ]; then
  for _lw_name in $(ls -1 "$HOME/.jdks" 2>/dev/null | grep '^jdk-25' | sort -t. -k1,1 -k2,2n -k3,3n -k4,4n); do
    for _lw_home in "$HOME/.jdks/$_lw_name" "$HOME/.jdks/$_lw_name/Contents/Home"; do
      if _lw_java_in "$_lw_home" >/dev/null; then
        _lw_jdk=$_lw_home
      fi
    done
  done
fi
if [ -n "$_lw_jdk" ]; then
  JAVA_HOME=$_lw_jdk
  export JAVA_HOME
elif [ -n "${JAVA_HOME:-}" ]; then
  echo "No portable JDK 25 in $HOME/.jdks. Keeping JAVA_HOME=$JAVA_HOME"
fi

_lw_java=""
if [ -n "${JAVA_HOME:-}" ]; then
  if _lw_java=$(_lw_java_in "$JAVA_HOME"); then
    _lw_path_front "$JAVA_HOME/bin"
    _lw_major=$(_lw_jdk_major "$JAVA_HOME")
    if [ -z "$_lw_major" ]; then
      echo "warning: can't read the Java version from $JAVA_HOME/release. The worker needs JDK 25 or later." >&2
    elif [ "$_lw_major" -lt 25 ]; then
      echo "warning: JAVA_HOME is JDK $_lw_major. The worker needs JDK 25 or later." >&2
    fi
  else
    _lw_java=""
    echo "warning: JAVA_HOME=$JAVA_HOME has no bin/java." >&2
  fi
fi
if [ -z "$_lw_java" ]; then
  if _lw_java=$(command -v java 2>/dev/null); then
    echo "warning: using java from PATH ($_lw_java). Check that it's JDK 25 or later." >&2
  else
    _lw_java=""
    echo "warning: no Java found. Install a JDK 25 into $HOME/.jdks or set JAVA_HOME." >&2
  fi
fi

# 3. and 4. Real-worker test variables. On Windows, Rust and Java need native paths.
_lw_jar="$_lw_repo/engine/cryptomator-worker/target/lockwell-worker.jar"
if [ ! -f "$_lw_jar" ]; then
  echo "warning: the worker jar isn't built yet. Build it with: bash scripts/build-worker.sh" >&2
fi
if [ "$_lw_windows" = 1 ] && command -v cygpath >/dev/null 2>&1; then
  _lw_jar=$(cygpath -w "$_lw_jar")
  if [ -n "$_lw_java" ]; then _lw_java=$(cygpath -w "$_lw_java"); fi
fi
if [ -n "$_lw_java" ]; then
  LOCKWELL_JAVA=$_lw_java
  export LOCKWELL_JAVA
fi
LOCKWELL_WORKER_JAR=$_lw_jar
export LOCKWELL_WORKER_JAR PATH
if [ -n "${LOCKWELL_REQUIRE_WORKER:-}" ]; then
  export LOCKWELL_REQUIRE_WORKER
fi

echo "Lockwell dev environment"
echo "  cargo                     $(command -v cargo 2>/dev/null)"
echo "  JAVA_HOME                 ${JAVA_HOME:-}"
echo "  LOCKWELL_JAVA           ${LOCKWELL_JAVA:-}"
echo "  LOCKWELL_WORKER_JAR     ${LOCKWELL_WORKER_JAR:-}"
if [ -n "${LOCKWELL_REQUIRE_WORKER:-}" ]; then
  echo "  LOCKWELL_REQUIRE_WORKER $LOCKWELL_REQUIRE_WORKER"
fi

unset -f _lw_path_front _lw_java_in _lw_jdk_major
unset _lw_src _lw_repo _lw_windows _lw_cargo_bin _lw_jdk _lw_name _lw_home _lw_java _lw_major _lw_jar _lw_c
