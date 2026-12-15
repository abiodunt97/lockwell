#!/usr/bin/env bash
# Builds Lockwell.app for the Mac this runs on.
#
#   Contents/MacOS/lockwell-desktop        the app (CFBundleExecutable)
#   Contents/MacOS/lockwell                the CLI and controller the app starts
#   Contents/MacOS/lockwell-touchid        Touch ID unlock (native/macos-touchid)
#   Contents/PlugIns/LockwellFinder.appex  the Finder right-click entries (native/macos-finder)
#   Contents/Resources/runtime/            a Java runtime made with jlink
#   Contents/Resources/engine/lockwell-worker.jar
#   Contents/Resources/LICENSE.txt, NOTICE.md
#   Contents/Info.plist                    with the .lwfolder and .lwfile document types
#
# The runtime and the worker go in Resources because code signing reserves Contents/MacOS
# for signed code (WorkerConfig::discover looks there in a bundle).
#
# Signing: with LOCKWELL_MACOS_APP_IDENTITY set to a "Developer ID Application" identity (its
# name or SHA-1), every program is signed for distribution, with the hardened runtime and a
# secure timestamp (ADR-008). LOCKWELL_MACOS_KEYCHAIN optionally names the keychain that holds
# it. Without an identity the bundle gets an ad-hoc signature, enough to run on this Mac.
# scripts/build-installer.sh signs and notarises the package around it.
#
# Usage:
#   bash scripts/bundle-macos.sh [--out DIR] [--skip-build | --sign-only]
#
# --skip-build reuses target/release and the worker jar as they are. It still makes the Java
# runtime and runs the worker once for its startup cache. --sign-only signs the DIR/Lockwell.app
# an earlier run made, and does nothing else: it builds nothing and starts nothing from the
# app, so it's the only mode to use where signing secrets are loaded (the release workflow).
# Needs a JDK 25 (from ~/.jdks or JAVA_HOME, as scripts/build-worker.sh finds it), Rust, and
# Node.js for the desktop frontend, and the Xcode command line tools (swiftc) for the Finder
# extension. Writes DIR/Lockwell.app, default target/bundle/macos.

set -euo pipefail

die() {
  echo "bundle-macos: $*" >&2
  exit 2
}

[ "$(uname -s)" = Darwin ] || die "this script builds a macOS app bundle and runs on macOS only"

repo=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
out="$repo/target/bundle/macos"
build=1
sign_only=0
while [ $# -gt 0 ]; do
  case "$1" in
    --out)
      [ $# -ge 2 ] || die "--out needs a folder"
      out=$2
      shift
      ;;
    --skip-build) build=0 ;;
    --sign-only) sign_only=1 ;;
    -h | --help)
      sed -n '2,31p' "$0" | sed 's/^# \{0,1\}//'
      exit 0
      ;;
    *) die "unknown option: $1 (try --help)" ;;
  esac
  shift
done

app="$out/Lockwell.app"
finder="$repo/native/macos-finder"
appex="$app/Contents/PlugIns/LockwellFinder.appex"

# Signs $app with the identity in the environment, or ad hoc without one. Only Apple's own
# tools run here, and nothing from the app.
sign_app() {
  identity=${LOCKWELL_MACOS_APP_IDENTITY:-}
  if [ -n "$identity" ]; then
    # Developer ID, inside out: each program before the bundle that holds it, because --deep
    # would give every program the same entitlements, or none.
    sign=(codesign --force --options runtime --timestamp --sign "$identity")
    if [ -n "${LOCKWELL_MACOS_KEYCHAIN:-}" ]; then sign+=(--keychain "$LOCKWELL_MACOS_KEYCHAIN"); fi
    # Every Mach-O file in the Java runtime. Its programs (java, jspawnhelper, keytool) get the
    # JVM's entitlements, its libraries none. The worker jar holds no native code.
    signed=0
    while IFS= read -r -d '' file; do
      kind=$(file -b "$file")
      case "$kind" in
        *Mach-O*executable*) "${sign[@]}" --entitlements "$repo/packaging/macos/java.entitlements" "$file" ;;
        *Mach-O*) "${sign[@]}" "$file" ;;
        *) continue ;;
      esac
      signed=$((signed + 1))
    done < <(find "$app/Contents/Resources/runtime" -type f -print0)
    [ "$signed" -gt 0 ] || die "found no programs to sign in the Java runtime"
    "${sign[@]}" "$app/Contents/MacOS/lockwell" "$app/Contents/MacOS/lockwell-touchid"
    "${sign[@]}" --entitlements "$finder/LockwellFinder.entitlements" "$appex"
    "${sign[@]}" "$app"
    codesign --verify --deep --strict --verbose=2 "$app"
    echo "Signed with $identity ($signed files in the Java runtime)"
  else
    # Ad hoc: everything first, then the extension again with its sandbox entitlement (--deep
    # alone would drop it), then the app again to seal the signed extension.
    codesign --force --deep --sign - "$app" 2>/dev/null
    codesign --force --sign - --entitlements "$finder/LockwellFinder.entitlements" "$appex"
    codesign --force --sign - "$app"
    codesign --verify --deep --strict "$app"
  fi
}

if [ "$sign_only" = 1 ]; then
  [ -d "$app" ] || die "$app is missing. Make it first, without --sign-only."
  sign_app
  echo "Signed $app"
  exit 0
fi

# The same JDK choice as scripts/build-worker.sh: the newest ~/.jdks/jdk-25*, else JAVA_HOME.
jdk=""
if [ -d "$HOME/.jdks" ]; then
  while IFS= read -r name; do
    for home in "$HOME/.jdks/$name/Contents/Home" "$HOME/.jdks/$name"; do
      if [ -x "$home/bin/jlink" ]; then
        jdk=$home
        break
      fi
    done
  done < <(ls -1 "$HOME/.jdks" 2>/dev/null | grep '^jdk-25' | sort -t. -k1,1 -k2,2n -k3,3n -k4,4n || true)
fi
if [ -z "$jdk" ] && [ -n "${JAVA_HOME:-}" ]; then
  jdk=$JAVA_HOME
fi
[ -n "$jdk" ] && [ -x "$jdk/bin/jlink" ] || die "no JDK with jlink found. Install a JDK 25 into ~/.jdks or set JAVA_HOME."

version=$(sed -n '/^\[workspace.package\]/,/^\[/s/^version *= *"\([^"]*\)".*/\1/p' "$repo/Cargo.toml")
[ -n "$version" ] || die "can't read the workspace version from Cargo.toml"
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

rm -rf "$app"
mkdir -p "$app/Contents/MacOS" "$app/Contents/Resources/engine"
cp "$repo/target/release/lockwell-desktop" "$repo/target/release/lockwell" "$app/Contents/MacOS/"
cp "$jar" "$app/Contents/Resources/engine/"
# The licence and the third-party notices go with every copy (docs/licensing-gate.md).
cp "$repo/LICENSE" "$app/Contents/Resources/LICENSE.txt"
cp "$repo/NOTICE.md" "$app/Contents/Resources/NOTICE.md"

# Only the modules the worker uses, without headers, man pages or debug data.
modules=$("$jdk/bin/jdeps" --multi-release 25 --ignore-missing-deps --print-module-deps "$jar")
[ -n "$modules" ] || die "jdeps found no modules in $jar"
"$jdk/bin/jlink" --add-modules "$modules" --strip-debug --no-header-files --no-man-pages \
  --output "$app/Contents/Resources/runtime"
# The worker's startup cache, made from the bundled runtime and jar themselves, before the app
# is signed: Java only uses it with the exact files it was made from (scripts/worker_aot.py).
if command -v python3 >/dev/null 2>&1; then
  python3 -I "$repo/scripts/worker_aot.py" "$app/Contents/Resources/runtime/bin/java" \
    "$app/Contents/Resources/engine/lockwell-worker.jar" "$app/Contents/Resources/engine/lockwell-worker.aot" ||
    die "making the worker startup cache failed"
else
  echo "warning: python3 isn't on PATH, so the app has no worker startup cache." \
    "Lockwell works without it, but each lock and unlock starts about half a second slower." >&2
fi

# Icons. The document types reuse the app icon until there are icons of their own.
iconset=$(mktemp -d)/Lockwell.iconset
mkdir -p "$iconset"
png="$repo/apps/desktop/src-tauri/icons/icon.png"
for size in 16 32 128 256 512; do
  sips -z "$size" "$size" "$png" --out "$iconset/icon_${size}x${size}.png" >/dev/null
  double=$((size * 2))
  sips -z "$double" "$double" "$png" --out "$iconset/icon_${size}x${size}@2x.png" >/dev/null
done
iconutil -c icns "$iconset" -o "$app/Contents/Resources/Lockwell.icns"
cp "$app/Contents/Resources/Lockwell.icns" "$app/Contents/Resources/ProtectedFolder.icns"
cp "$app/Contents/Resources/Lockwell.icns" "$app/Contents/Resources/ProtectedFile.icns"
rm -rf "$(dirname "$iconset")"

# Finder right-click entries: a Finder Sync extension. Its menu logic is checked first.
work=$(mktemp -d)
swiftc "$finder/LockwellMenu.swift" "$finder/tests/main.swift" -o "$work/menu-checks"
"$work/menu-checks" || die "the Finder menu checks failed"
mkdir -p "$appex/Contents/MacOS"
swiftc -O -parse-as-library -application-extension -module-name LockwellFinder \
  -target "$(uname -m)-apple-macos13.0" -Xlinker -e -Xlinker _NSExtensionMain \
  "$finder/FinderSync.swift" "$finder/LockwellMenu.swift" -o "$appex/Contents/MacOS/LockwellFinder"
rm -rf "$work"
# The app's icon beside each entry: 32 pixels, shown at 16 points.
mkdir -p "$appex/Contents/Resources"
sips -z 32 32 "$png" --out "$appex/Contents/Resources/MenuIcon.png" >/dev/null
cat >"$appex/Contents/Info.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>CFBundleDevelopmentRegion</key>
	<string>en</string>
	<key>CFBundleDisplayName</key>
	<string>Lockwell</string>
	<key>CFBundleExecutable</key>
	<string>LockwellFinder</string>
	<key>CFBundleIdentifier</key>
	<string>app.lockwell.desktop.finder</string>
	<key>CFBundleInfoDictionaryVersion</key>
	<string>6.0</string>
	<key>CFBundleName</key>
	<string>LockwellFinder</string>
	<key>CFBundlePackageType</key>
	<string>XPC!</string>
	<key>CFBundleShortVersionString</key>
	<string>$version</string>
	<key>CFBundleVersion</key>
	<string>$version</string>
	<key>LSMinimumSystemVersion</key>
	<string>13.0</string>
	<key>NSExtension</key>
	<dict>
		<key>NSExtensionAttributes</key>
		<dict/>
		<key>NSExtensionPointIdentifier</key>
		<string>com.apple.FinderSync</string>
		<key>NSExtensionPrincipalClass</key>
		<string>LockwellFinderSync</string>
	</dict>
</dict>
</plist>
EOF
plutil -lint "$appex/Contents/Info.plist" >/dev/null

# Touch ID unlock: the Secure Enclave and Touch ID helper the desktop app starts. Its
# sealing is checked first, with software keys.
touchid="$repo/native/macos-touchid"
work=$(mktemp -d)
swiftc "$touchid/TouchIdSeal.swift" "$touchid/tests/main.swift" -o "$work/touchid-checks"
"$work/touchid-checks" || die "the Touch ID checks failed"
rm -rf "$work"
swiftc -O -target "$(uname -m)-apple-macos13.0" "$touchid/TouchIdSeal.swift" "$touchid/main.swift" \
  -o "$app/Contents/MacOS/lockwell-touchid"

plist="$app/Contents/Info.plist"
cat >"$plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>CFBundleDevelopmentRegion</key>
	<string>en</string>
	<key>CFBundleDisplayName</key>
	<string>Lockwell</string>
	<key>CFBundleExecutable</key>
	<string>lockwell-desktop</string>
	<key>CFBundleIconFile</key>
	<string>Lockwell.icns</string>
	<key>CFBundleIdentifier</key>
	<string>app.lockwell.desktop</string>
	<key>CFBundleInfoDictionaryVersion</key>
	<string>6.0</string>
	<key>CFBundleName</key>
	<string>Lockwell</string>
	<key>CFBundlePackageType</key>
	<string>APPL</string>
	<key>CFBundleShortVersionString</key>
	<string>$version</string>
	<key>CFBundleVersion</key>
	<string>$version</string>
	<key>LSMinimumSystemVersion</key>
	<string>13.0</string>
	<key>NSHighResolutionCapable</key>
	<true/>
</dict>
</plist>
EOF
# CFBundleDocumentTypes, UTExportedTypeDeclarations and the lockwell:// URL scheme the Finder
# extension uses, generated by crates/platform-api.
/usr/libexec/PlistBuddy -c "Merge $repo/packaging/macos/Info.plist.fragment.xml" "$plist" >/dev/null
plutil -lint "$plist" >/dev/null

sign_app

echo "Built $app (Lockwell $version)"
echo "Move it to /Applications and run: /Applications/Lockwell.app/Contents/MacOS/lockwell register-shell"
echo "That registers the item types and turns on the Finder right-click entries."
