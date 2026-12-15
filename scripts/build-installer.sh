#!/usr/bin/env bash
# Builds the Lockwell installer for the OS this runs on. On Windows, use
# scripts/build-installer.ps1 instead.
#
#   macOS: target/installer/Lockwell-<version>-macos-<arch>.pkg (arch: arm64 or x86_64)
#     Installs Lockwell.app (from scripts/bundle-macos.sh, with its own Java runtime) in
#     /Applications, then turns on the Finder entries for the user at the screen. The app
#     offers macFUSE itself, the first time an item is unlocked. Before it replaces a running
#     Lockwell it asks that user, then locks every item and stops Lockwell.
#
#   Linux: target/installer/lockwell-<version>-linux-<arch>.run
#     packaging/linux/setup.sh in front of a .tar.gz of the install folder: both programs,
#     the worker and a trimmed Java runtime made with jdeps and jlink. "sudo sh" on it installs
#     Lockwell in /opt/lockwell (see the top of setup.sh).
#
# Both carry LICENSE (as LICENSE.txt) and NOTICE.md.
#
# Usage:
#   bash scripts/build-installer.sh [--skip-build] [--skip-check] [--app-only | --package-only]
#
# --skip-build reuses the frontend, the worker and the programs as they are. --skip-check
# doesn't run "lockwell doctor" from the Linux install folder before packing it. Needs the
# tools in "Build from source" in README.md. On macOS, also those scripts/bundle-macos.sh
# lists.
#
# 2 steps for macOS, so no build code ever runs where the signing secrets are loaded:
# --app-only makes target/installer/macos/Lockwell.app with an ad-hoc signature and stops.
# --package-only signs that app, packages it and notarises it. It builds nothing and starts
# nothing from the app. The release workflow runs them in 2 jobs, on 2 computers.
#
# macOS signing, all optional (packaging/macos/README.md, "Signing and notarisation"):
#   LOCKWELL_MACOS_APP_IDENTITY        "Developer ID Application: ..." signs the app
#   LOCKWELL_MACOS_INSTALLER_IDENTITY  "Developer ID Installer: ..." signs the package
#   LOCKWELL_MACOS_KEYCHAIN            the keychain that holds both, if not the default
#   LOCKWELL_NOTARY_PROFILE            a notarytool keychain profile, or else all 3 of:
#   LOCKWELL_NOTARY_APPLE_ID, LOCKWELL_NOTARY_TEAM_ID, LOCKWELL_NOTARY_PASSWORD
#                                      (an app-specific password)
# With notary credentials set, Apple's notary service checks the signed package and the
# ticket is stapled to it. Without any of them, the app gets an ad-hoc signature and the
# package isn't signed.

set -euo pipefail

die() {
  echo "build-installer: $*" >&2
  exit 2
}

repo=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
work="$repo/target/installer"
build=1
check=1
app_only=0
package_only=0
while [ $# -gt 0 ]; do
  case "$1" in
    --skip-build) build=0 ;;
    --skip-check) check=0 ;;
    --app-only) app_only=1 ;;
    --package-only) package_only=1 ;;
    -h | --help)
      sed -n '2,40p' "$0" | sed 's/^# \{0,1\}//'
      exit 0
      ;;
    *) die "unknown option: $1 (try --help)" ;;
  esac
  shift
done

if [ "$app_only" = 1 ] && [ "$package_only" = 1 ]; then die "--app-only and --package-only are 2 separate steps"; fi
if [ "$app_only$package_only" != 00 ] && [ "$(uname -s)" != Darwin ]; then
  die "--app-only and --package-only are for macOS"
fi

version=$(sed -n '/^\[workspace.package\]/,/^\[/s/^version *= *"\([^"]*\)".*/\1/p' "$repo/Cargo.toml")
[ -n "$version" ] || die "can't read the workspace version from Cargo.toml"
mkdir -p "$work"

# Sends the package to Apple's notary service, waits for the answer, and staples the ticket
# to the package so it opens without a network check.
notarize() {
  local pkg=$1 auth=() result status id
  if [ -n "${LOCKWELL_NOTARY_PROFILE:-}" ]; then
    auth=(--keychain-profile "$LOCKWELL_NOTARY_PROFILE")
    if [ -n "${LOCKWELL_MACOS_KEYCHAIN:-}" ]; then auth+=(--keychain "$LOCKWELL_MACOS_KEYCHAIN"); fi
  elif [ -n "${LOCKWELL_NOTARY_APPLE_ID:-}" ]; then
    [ -n "${LOCKWELL_NOTARY_TEAM_ID:-}" ] && [ -n "${LOCKWELL_NOTARY_PASSWORD:-}" ] ||
      die "LOCKWELL_NOTARY_APPLE_ID needs LOCKWELL_NOTARY_TEAM_ID and LOCKWELL_NOTARY_PASSWORD too"
    auth=(--apple-id "$LOCKWELL_NOTARY_APPLE_ID" --team-id "$LOCKWELL_NOTARY_TEAM_ID"
      --password "$LOCKWELL_NOTARY_PASSWORD")
  else
    die "no notary credentials set"
  fi
  echo "Sending $(basename "$pkg") to Apple's notary service. This usually takes a few minutes."
  result=$(mktemp)
  xcrun notarytool submit "$pkg" "${auth[@]}" --wait --output-format json >"$result" || true
  status=$(plutil -extract status raw -o - "$result" 2>/dev/null || true)
  id=$(plutil -extract id raw -o - "$result" 2>/dev/null || true)
  if [ "$status" != Accepted ]; then
    cat "$result" >&2
    if [ -n "$id" ]; then xcrun notarytool log "$id" "${auth[@]}" >&2 || true; fi
    rm -f "$result"
    die "Apple's notary service didn't accept $(basename "$pkg") (status: ${status:-no answer})"
  fi
  rm -f "$result"
  xcrun stapler staple "$pkg" || die "couldn't staple the notary ticket to $(basename "$pkg")"
  xcrun stapler validate "$pkg" || die "the stapled ticket in $(basename "$pkg") doesn't check out"
}

build_macos() {
  local skip=() app_identity=${LOCKWELL_MACOS_APP_IDENTITY:-} pkg_identity=${LOCKWELL_MACOS_INSTALLER_IDENTITY:-}
  local notary=0
  if [ -n "${LOCKWELL_NOTARY_PROFILE:-}${LOCKWELL_NOTARY_APPLE_ID:-}" ]; then notary=1; fi
  if [ "$notary" = 1 ]; then
    # Apple only notarises a package that's signed, with an app inside that's signed too.
    [ -n "$app_identity" ] && [ -n "$pkg_identity" ] ||
      die "notarising needs LOCKWELL_MACOS_APP_IDENTITY and LOCKWELL_MACOS_INSTALLER_IDENTITY"
  fi
  local app="$work/macos/Lockwell.app"
  if [ "$package_only" = 1 ]; then
    [ -d "$app" ] || die "$app is missing. Make it first with --app-only."
    skip=(--sign-only)
  elif [ "$build" = 0 ]; then
    skip=(--skip-build)
  fi
  if [ "$app_only" = 1 ]; then
    # Ad hoc, whatever is set: the next step signs it.
    unset LOCKWELL_MACOS_APP_IDENTITY
  fi
  bash "$repo/scripts/bundle-macos.sh" --out "$work/macos" "${skip[@]+"${skip[@]}"}"
  [ -d "$app" ] || die "bundle-macos.sh didn't make $app"
  if [ "$app_only" = 1 ]; then
    echo "App: $app. Package it with --package-only."
    return
  fi

  local temp root scripts plist pkg
  temp=$(mktemp -d)
  root="$temp/root"
  scripts="$temp/scripts"
  plist="$temp/components.plist"
  mkdir -p "$root/Applications" "$scripts"
  ditto "$app" "$root/Applications/Lockwell.app"

  # Both scripts run as root. Lockwell refuses root, so they run it as the user at the screen,
  # in that user's login session (launchctl asuser), where Finder and System Settings live.
  cat >"$scripts/preinstall" <<'EOF'
#!/bin/sh
# Stops a running Lockwell before its files are replaced: they serve the unlocked items. It's
# asked again every 10 seconds, because it refuses while an operation is still being undone.
app=/Applications/Lockwell.app/Contents
user=$(stat -f %Su /dev/console)
running() { pgrep -f "^$app/(MacOS/lockwell |Resources/runtime/bin/java )" >/dev/null 2>&1; }
running || exit 0
if [ -z "$user" ] || [ "$user" = root ]; then exit 1; fi
uid=$(id -u "$user")
as_user() { launchctl asuser "$uid" sudo -u "$user" "$@"; }
# With --unattended Lockwell keeps what the locks have to say (changes that didn't reach
# storage, for example), and the app shows it the next time it opens. A Lockwell from before
# that option answers with exit code 2, and gets the older command.
ask_to_stop() {
  status=0
  as_user "$app/MacOS/lockwell" shutdown --unattended || status=$?
  if [ "$status" = 2 ]; then as_user "$app/MacOS/lockwell" shutdown || true; fi
}
answer=$(as_user osascript -e 'button returned of (display dialog "Lockwell is running, and some items may be unlocked.

Lock every item and stop Lockwell? Save your work in files from Lockwell drives first. A lock, restore or password change in progress is stopped and undone." buttons {"Stop installing", "Lock and continue"} default button 2 with title "Lockwell" with icon caution)' 2>/dev/null) || exit 1
[ "$answer" = "Lock and continue" ] || exit 1
# The app starts the controller again while it's open.
pkill -f "^$app/MacOS/lockwell-desktop" 2>/dev/null || true
waited=0
while running && [ "$waited" -lt 30 ]; do
  if [ $((waited % 10)) = 0 ]; then ask_to_stop; fi
  sleep 1
  waited=$((waited + 1))
done
running || exit 0
as_user osascript -e 'display dialog "Lockwell is still running, so nothing was installed.

If a file from a Lockwell drive is still open, close it. If a lock, restore or password change was running, Lockwell is still undoing it, which can take a few minutes. Then install again." buttons {"OK"} default button 1 with title "Lockwell" with icon caution' >/dev/null 2>&1 || true
exit 1
EOF
  cat >"$scripts/postinstall" <<'EOF'
#!/bin/sh
# The item types and the Finder entries, for the user at the screen.
user=$(stat -f %Su /dev/console)
if [ -z "$user" ] || [ "$user" = root ]; then exit 0; fi
uid=$(id -u "$user")
launchctl asuser "$uid" sudo -u "$user" /Applications/Lockwell.app/Contents/MacOS/lockwell register-shell || true
exit 0
EOF
  chmod 755 "$scripts/preinstall" "$scripts/postinstall"

  # Always /Applications: an older copy the user moved elsewhere isn't updated in place.
  pkgbuild --analyze --root "$root" "$plist" >/dev/null
  /usr/libexec/PlistBuddy -c "Set :0:BundleIsRelocatable false" "$plist"
  # Apple silicon and Intel Macs each get their own package: the programs and the Java
  # runtime are built for the Mac this runs on.
  pkg="$work/Lockwell-$version-macos-$(uname -m).pkg"
  local sign=()
  if [ -n "$pkg_identity" ]; then
    sign=(--sign "$pkg_identity" --timestamp)
    if [ -n "${LOCKWELL_MACOS_KEYCHAIN:-}" ]; then sign+=(--keychain "$LOCKWELL_MACOS_KEYCHAIN"); fi
  fi
  # Keep the existing receipt and install scripts in the component. Sign the
  # final distribution so the artwork and Installer pages are covered too.
  pkgbuild --root "$root" --component-plist "$plist" --identifier app.lockwell.desktop.pkg \
    --version "$version" --install-location / --scripts "$scripts" "$temp/Lockwell-component.pkg"
  sed -e "s/@VERSION@/$version/g" -e "s/@ARCH@/$(uname -m)/g" \
    "$repo/packaging/macos/Distribution.xml" >"$temp/Distribution.xml"
  productbuild --distribution "$temp/Distribution.xml" --package-path "$temp" \
    --resources "$repo/packaging/macos/resources" "${sign[@]+"${sign[@]}"}" "$pkg"
  rm -rf "$temp"
  local notarized=0
  if [ -n "$pkg_identity" ]; then pkgutil --check-signature "$pkg"; fi
  if [ "$notary" = 1 ]; then
    notarize "$pkg"
    notarized=1
  fi
  echo ""
  echo "Installer: $pkg"
  echo "SHA-256:   $(shasum -a 256 "$pkg" | cut -d' ' -f1)"
  if [ "$notarized" = 1 ]; then
    echo "Signed with a Developer ID and notarised by Apple. It opens without a warning."
  elif [ -n "$pkg_identity" ]; then
    echo "Signed, but not notarised: macOS still blocks it on first open. Set the notary"
    echo "variables (see the top of this script) to notarise it."
  else
    echo "It isn't signed with a Developer ID, so macOS blocks it on first open. Open it from Finder"
    echo "with Control-click, Open, or allow it in System Settings, Privacy & Security."
  fi
}

# The same JDK choice as scripts/build-worker.sh: the newest ~/.jdks/jdk-25*, else JAVA_HOME.
find_jdk() {
  local name jdk=""
  if [ -d "$HOME/.jdks" ]; then
    while IFS= read -r name; do
      if [ -x "$HOME/.jdks/$name/bin/jlink" ]; then jdk="$HOME/.jdks/$name"; fi
    done < <(ls -1 "$HOME/.jdks" 2>/dev/null | grep '^jdk-25' | sort -t. -k1,1 -k2,2n -k3,3n -k4,4n || true)
  fi
  if [ -z "$jdk" ] && [ -n "${JAVA_HOME:-}" ]; then jdk=$JAVA_HOME; fi
  [ -n "$jdk" ] && [ -x "$jdk/bin/jlink" ] || die "no JDK with jlink found. Install a JDK 25 into ~/.jdks or set JAVA_HOME."
  echo "$jdk"
}

build_linux() {
  local jdk arch jar stage modules run payload
  jdk=$(find_jdk)
  arch=$(uname -m)
  jar="$repo/engine/cryptomator-worker/target/lockwell-worker.jar"
  if [ "$build" = 1 ]; then
    npm --prefix "$repo/apps/desktop" ci
    npm --prefix "$repo/apps/desktop" run build
    bash "$repo/scripts/build-worker.sh" --skip-tests
    (cd "$repo" && cargo build --release --locked -p lockwell-launcher -p lockwell-desktop)
  fi
  for f in "$repo/target/release/lockwell" "$repo/target/release/lockwell-desktop" "$jar"; do
    [ -f "$f" ] || die "$f is missing. Run without --skip-build."
  done

  # The install folder, as packaging/linux/README.md describes it.
  stage="$work/linux/lockwell"
  rm -rf "$work/linux"
  mkdir -p "$stage/engine"
  cp "$repo/target/release/lockwell" "$repo/target/release/lockwell-desktop" "$stage/"
  cp "$jar" "$stage/engine/"
  # The licence and the third-party notices go with every copy (docs/licensing-gate.md).
  cp "$repo/LICENSE" "$stage/LICENSE.txt"
  cp "$repo/NOTICE.md" "$stage/NOTICE.md"
  modules=$("$jdk/bin/jdeps" --multi-release 25 --ignore-missing-deps --print-module-deps "$jar")
  [ -n "$modules" ] || die "jdeps found no modules in $jar"
  "$jdk/bin/jlink" --add-modules "$modules" --strip-debug --no-header-files --no-man-pages \
    --output "$stage/runtime"
  # The worker's startup cache, made from the staged runtime and jar themselves: Java only uses
  # it with the exact files it was made from (scripts/worker_aot.py). tar and the installer's
  # mv keep their modification times, which Java checks too.
  if command -v python3 >/dev/null 2>&1; then
    python3 -I "$repo/scripts/worker_aot.py" "$stage/runtime/bin/java" "$stage/engine/lockwell-worker.jar" \
      "$stage/engine/lockwell-worker.aot" || die "making the worker startup cache failed"
  else
    echo "warning: python3 isn't on PATH, so the installer has no worker startup cache." \
      "Lockwell works without it, but each lock and unlock starts about half a second slower." >&2
  fi
  # A release build only uses the runtime and the worker beside it, so this checks the layout.
  if [ "$check" = 1 ]; then
    "$stage/lockwell" doctor || die "lockwell doctor failed in $stage"
  fi

  payload="$work/linux/payload.tar.gz"
  tar -C "$work/linux" -czf "$payload" lockwell
  run="$work/lockwell-$version-linux-$arch.run"
  sed -e "s/@VERSION@/$version/" -e "s/@ARCH@/$arch/" "$repo/packaging/linux/setup.sh" >"$run"
  printf '__LOCKWELL_PAYLOAD__\n' >>"$run"
  cat "$payload" >>"$run"
  chmod 755 "$run"
  echo ""
  echo "Installer: $run ($(du -h "$run" | cut -f1))"
  echo "SHA-256:   $(sha256sum "$run" | cut -d' ' -f1)"
  echo "Install it with: sudo sh $(basename "$run")"
}

case "$(uname -s)" in
  Darwin) build_macos ;;
  Linux) build_linux ;;
  *) die "this script builds the macOS and Linux installers. On Windows, run scripts/build-installer.ps1." ;;
esac
