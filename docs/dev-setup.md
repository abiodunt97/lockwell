# Developer setup

How to build and test Lockwell from source. Everything here installs per user. You
don't need admin rights, and nothing here installs a driver or a service.

Use synthetic test data only. Never point a test, a debug build or a prototype at real
files.

## 1. What you need

| Tool | Version | Used for |
| --- | --- | --- |
| Rust via [rustup](https://rustup.rs/) | 1.100.1, pinned by `rust-toolchain.toml` | All Rust crates and the launcher |
| JDK | Eclipse Temurin 25 (development uses `25.0.5.1+2`) | Building and running the engine worker |
| Apache Maven | 3.9.9 | Building the engine worker |
| Node.js with npm | Node 22 | Building and testing the desktop frontend in `apps/desktop` |
| Python | 3.11 or later | Fixture generator and `scripts/check_dep_ages.py` |
| Git | any recent version | Source control |

Development has run on Windows 11 x64 and on macOS 26 (Apple Silicon). Linux is tested in
an Ubuntu 24.04 container (arm64) with FUSE, and on the CI's Ubuntu 24.04 x64 runner.

Extra system packages:

- **macOS:** the Xcode command line tools (`xcode-select --install`). For mounting, see
  section 7.
- **Linux (Ubuntu, Debian):** the C toolchain and the libraries Tauri's webview builds
  against, plus FUSE 3 for mounting:

  ```bash
  sudo apt-get install build-essential pkg-config libwebkit2gtk-4.1-dev libgtk-3-dev \
    librsvg2-dev libsoup-3.0-dev fuse3
  ```

## 2. Rust

1. Install rustup for your user from <https://rustup.rs/>. On Windows, the installer also
   asks for the MSVC build tools if they're missing.
2. Open a terminal in the repository root. `rust-toolchain.toml` pins:

   ```toml
   [toolchain]
   channel = "1.100.1"
   components = ["clippy", "rustfmt"]
   profile = "minimal"
   ```

   Current rustup versions install that toolchain the first time you run `cargo` in the
   repository. If yours doesn't, install it by hand:

   ```powershell
   rustup toolchain install 1.100.1 --profile minimal --component clippy,rustfmt
   ```
3. If `cargo` isn't found in a new PowerShell window, add it to the path for that window:

   ```powershell
   $env:Path = "$env:USERPROFILE\.cargo\bin;$env:Path"
   ```

### Build and test

On Windows, build the desktop frontend first (section 2a). Then:

```powershell
cargo build --workspace
cargo test --workspace
cargo clippy --workspace --all-targets
cargo fmt --all --check
```

Test a single crate with `-p`, for example `cargo test -p lockwell-core`.

## 2a. Desktop frontend (before any cargo build)

The desktop app `apps/desktop/src-tauri` embeds the built frontend from
`apps/desktop/dist` at compile time. That folder is gitignored, so a fresh checkout doesn't
have it, and tauri-codegen panics while compiling `lockwell-desktop` when it's missing.
That breaks `cargo build`, `cargo test` and `cargo clippy` for the whole workspace. So on
every OS, run these 2 commands from the repository root before any of them:

```powershell
npm --prefix apps/desktop ci
npm --prefix apps/desktop run build
```

`npm ci` installs exactly the versions in `apps/desktop/package-lock.json`. `npm run build`
type-checks the TypeScript and writes `apps/desktop/dist`. Run the build again after
changing anything under `apps/desktop/src`, or the desktop executable keeps the old UI.

Frontend tests: `npm --prefix apps/desktop test` (Vitest). The browser tests use a mocked
command layer: set `LOCKWELL_PLAYWRIGHT_CHANNEL=msedge` to use the installed Edge (`chrome`
for Google Chrome, also on a Mac without Playwright's own browser), then run
`npm --prefix apps/desktop run test:ui`. `scripts/test-and-build.sh` doesn't run the browser
tests.

## 2b. Dependency ages

Every dependency, direct and transitive, Rust and npm, must have been published at least
14 days before it's locked. A release that's only days old hasn't had time for anyone to
spot a broken or malicious version. This is the same reasoning as the `fuse-nio-adapter`
pin in the worker.

```powershell
python scripts\check_dep_ages.py
```

It reads `Cargo.lock` and `apps/desktop/package-lock.json`, looks up each publish date on
crates.io and the npm registry, and exits 1 listing every entry published after the cutoff
(today minus `--min-days`, default 14, in UTC). A lookup that fails also counts as a
failure. It sends a generic User-Agent and waits 1 second between requests, so the first
run takes about 10 minutes. Publish dates never change, so it caches them in
`lockwell-dep-ages-<user>` under the system temp folder and later runs only look up new
entries. CI runs it in the `dependency-age` job. Its offline tests:
`python -B -m unittest discover -s scripts -p "test_*.py"`.

`scripts/dep-age-exceptions.toml` lists the few exact versions allowed to be younger,
each with a reason, for example a release that fixes a security bug every older release
has. The check prints them on every run and adds a note once an entry is old enough, so
it can be removed.

The check doesn't read Maven. The worker's versions are pinned exactly in
`engine/cryptomator-worker/pom.xml` and follow the same rule by hand. 1 exception is
current: fuse-nio-adapter 7.1.0 and the jfuse 0.8.1 it brings were pinned on 2026-12-05,
before they were 14 days old, because editing in an unlocked item on macOS needs them. Their
source diffs were read and their signatures checked first. The comment beside the pin says
what was checked. From 2026-12-16 it's an ordinary pin.

The worker's artifacts are pinned by hash too, like `Cargo.lock` and `package-lock.json`.
`engine/cryptomator-worker/.mvn/checksums/checksums.sha256` holds the SHA-256 of every file
the build resolves: dependencies, plugins, the test plugins' providers and all their POMs.
`engine/cryptomator-worker/.mvn/maven.config` turns on Maven's own check (the resolver's trusted
checksums, Maven 3.9.2 or later) for both build scripts and for `mvn` in the worker folder: a
file with another hash, or one that isn't listed, fails the build, also when it's already in
`~/.m2`. After changing a version in `pom.xml`:

```sh
bash scripts/build-worker.sh --update-pins
```

It builds and runs every test once with the check in record mode and adds what it resolves to
the file, sorted. It also records what the SBOM plugin resolves. CI's SBOM job runs
`bash scripts/build-worker.sh --sbom`, which builds nothing: it writes the worker's CycloneDX
SBOM to `target/bom.json` in the worker folder with the `cyclonedx-maven-plugin` version
pinned in `pom.xml`, checked against the same checksums. Then review the diff: only the
artifacts you changed and what they bring should be new. The new files must still be 14 days
old, as above. Maven 3.9 (the CI runners)
and Maven 3.10 resolve a few different plugin POMs, so record with both, for example once on
your machine and once in the `lockwell-linux-dev` container. Entries nothing uses any more do
no harm. To drop them, delete the file and record with both again.

When it lists a young entry:

- Rust: `cargo update -p <name>@<young version> --precise <older version>`, picking the
  newest version published on or before the cutoff that the requirements allow. For a
  direct dependency, pin it with `=` in that crate's `Cargo.toml`, as
  `apps/desktop/src-tauri/Cargo.toml` does for `tauri` and `wry`.
- npm: add the package to `overrides` in `apps/desktop/package.json` with the newest
  version published on or before the cutoff, then run
  `npm --prefix apps/desktop install --package-lock-only` and check with `npm ls`.
- Before downgrading, check that the newer release doesn't fix a security or soundness
  bug (its changelog, yanked releases in between, and the RustSec database). If it does,
  keep it and add an exception instead.

The workspace uses Rust edition 2024. Dependency versions are declared once in the root
`Cargo.toml` under `[workspace.dependencies]`, and crates refer to them with
`name.workspace = true`. `Cargo.lock` pins exact versions.

## 3. JDK 25 (portable, no installer)

1. Download the Temurin 25 JDK **zip** for your platform from
   <https://adoptium.net/temurin/releases/>. Pick the archive, not the installer.
2. Extract it to `%USERPROFILE%\.jdks\`. On this machine that gives
   `%USERPROFILE%\.jdks\jdk-25.0.5.1+2`.
3. Set it for the current PowerShell window only:

   ```powershell
   $env:JAVA_HOME = "$env:USERPROFILE\.jdks\jdk-25.0.5.1+2"
   $env:Path = "$env:JAVA_HOME\bin;$env:Path"
   java -version
   ```

Nothing is written to the system or the registry, so several JDKs can sit side by side.

## 4. Maven 3.9.9

1. Download the binary zip of Apache Maven 3.9.9 from <https://maven.apache.org/download.cgi>
   and extract it to a folder in your user profile.
2. Add its `bin` folder to `Path` for your user or your terminal session.
3. Check with `mvn -version`. It should report Maven 3.9.9 and Java 25.

Maven downloads dependencies into `~/.m2/repository`.

## 5. Building the engine worker

```powershell
$env:JAVA_HOME = "$env:USERPROFILE\.jdks\jdk-25.0.5.1+2"
$env:Path = "$env:JAVA_HOME\bin;$env:Path"
Set-Location engine\cryptomator-worker
mvn -B verify
```

`mvn -B verify` compiles the worker, runs its unit tests, builds the shaded jar
`engine/cryptomator-worker/target/lockwell-worker.jar` and then runs the
integration tests against that jar as a child process.

The jar contains upstream AGPLv3 code. Share it only in a release that meets
[licensing-gate.md](licensing-gate.md), which comes with its notices and source.

The worker contract is [engine-worker-protocol.md](engine-worker-protocol.md).

## 6. Environment variables

These variables only point Lockwell at programs and folders. They never carry secrets.
Lockwell never reads a password from an environment variable or a command-line argument,
and tests don't either.

| Variable | Meaning |
| --- | --- |
| `LOCKWELL_JAVA` | Full path to the `java` executable used to start the engine worker, for example `%USERPROFILE%\.jdks\jdk-25.0.5.1+2\bin\java.exe` |
| `LOCKWELL_WORKER_JAR` | Full path to `lockwell-worker.jar`, for example the one built in section 5. Like `LOCKWELL_JAVA`, read by debug builds only: release builds ignore both and start the runtime and worker installed next to the program |
| `LOCKWELL_HOME` | Replaces the per-user Lockwell data folder on every platform. Must be an absolute path. Meant for tests and portable setups |

Without `LOCKWELL_HOME`, the per-user data folder is (`crates/platform-api/src/appdirs.rs`):

| Platform | Data folder | Runtime and mounts |
| --- | --- | --- |
| Windows | `%LOCALAPPDATA%\Lockwell` (local, never roaming) | `run` and `mounts` under the data folder |
| macOS | `~/Library/Application Support/Lockwell` | `run` and `mounts` under the data folder |
| Linux | `$XDG_STATE_HOME/lockwell` (default `~/.local/state/lockwell`) | `$XDG_RUNTIME_DIR/lockwell`, which must be set. When that folder isn't yours with mode `0700` (`/tmp`, for example), `/run/user/<uid>/lockwell` if that one is, else `run` and `mounts` under the data folder |

With `LOCKWELL_HOME` set, everything goes under that folder: `journal`, `run`,
`mounts`, `logs`, `crash` and the catalogue file `catalogue.sqlite3`. Point it at a fresh
temporary folder when you test, so tests never touch your real profile:

```powershell
$env:LOCKWELL_HOME = Join-Path $env:TEMP "lockwell-dev"
$env:LOCKWELL_JAVA = "$env:USERPROFILE\.jdks\jdk-25.0.5.1+2\bin\java.exe"
$env:LOCKWELL_WORKER_JAR = "$PWD\engine\cryptomator-worker\target\lockwell-worker.jar"
cargo test --workspace
```

Lockwell creates these folders private to the current user. The catalogue and journals
hold location metadata, so keep them out of synced or roaming folders.

## 7. Mount drivers

Creating, verifying and changing vaults doesn't need a driver. **Mounting** an unlocked
view does:

| OS | Driver |
| --- | --- |
| Windows | [WinFsp](https://winfsp.dev/) |
| macOS | [macFUSE](https://osxfuse.github.io/) or [FUSE-T](https://www.fuse-t.org/) |
| Linux | FUSE 3 (`libfuse3`, usually the `fuse3` package) and access to `/dev/fuse` |

Installing a driver needs admin rights on Windows and macOS, and may need a restart or a
security approval on macOS. Don't install a driver on a shared or managed machine without
permission. The worker's `hello` reply reports `"mount": false` when no supported driver
is available, and mount requests then fail with `DEPENDENCY_MISSING`. Real mounts are
tested with WinFsp 2.2 on Windows, macFUSE 5.5 on macOS 26 and FUSE 3 on Linux. On macOS,
turn the macFUSE file system extension on (System Settings, General, Login Items &
Extensions, File System Extensions) before you run them, or every mount waits.

Set `LOCKWELL_EXPECT_MOUNT=1` when a driver is installed, so the real mount tests run
instead of skipping (`scripts/worker_hello.py --expect-mount` tells you). On Linux in a
container, give it the device: `docker run --device /dev/fuse --cap-add SYS_ADMIN
--security-opt apparmor=unconfined`, and run the tests as a normal user, because Lockwell
refuses to run as root.

GitHub's Windows runners run every program as administrator with User Account Control off,
which Lockwell refuses. So CI's test job sets `LOCKWELL_TEST_ALLOW_ADMINISTRATOR=1` on
Windows. Only debug builds, which the tests are, honour it. Release builds ignore it.

CI mounts on Ubuntu (FUSE 3 is on the runner) and on Windows: the Windows job installs WinFsp
2.2 silently, from its GitHub release, after checking the download against a pinned SHA-256
(the "Install WinFsp" step in `.github/workflows/ci.yml`). Delete that step to go back to
Windows tests without mounts. The macOS runners have no macFUSE, which needs a user's
approval, so their mount tests skip and FSKit mounts are tested only on a developer's Mac.

## 7a. Running the desktop app on macOS and Linux

- macOS: `bash scripts/bundle-macos.sh` builds `target/bundle/macos/Lockwell.app` with a
  jlink runtime, the worker and the Finder extension inside, signed ad hoc. Then
  `target/bundle/macos/Lockwell.app/Contents/MacOS/lockwell register-shell` registers it and
  turns the Finder entries on. `unregister-shell` undoes that. See
  [packaging/macos/README.md](../packaging/macos/README.md) and
  [native/macos-finder/README.md](../native/macos-finder/README.md).
- Linux: `target/debug/lockwell register-shell` registers `lockwell-desktop` from the same
  folder for your user. `unregister-shell` removes it. See
  [packaging/linux/README.md](../packaging/linux/README.md). The file manager starts it
  without the `LOCKWELL_JAVA` and `LOCKWELL_WORKER_JAR` that `dev-env.sh` set in your
  terminal, so its entries fail with "the bundled Java runtime wasn't found next to
  Lockwell". Test them with an installer build instead.
- Windows: the same goes for `target\debug\lockwell.exe register-shell`. File Explorer
  doesn't have `dev-env.ps1`'s paths, so test its entries with the setup program, which
  replaces a debug build's entries.
- Installers: `scripts/build-installer.ps1` on Windows and `scripts/build-installer.sh` on
  macOS and Linux build release installers with a bundled Java runtime. See "Build the setup
  programs" in the [README](../README.md#build-the-setup-programs). Releases come from
  `.github/workflows/release.yml` ([releasing.md](releasing.md)).

Point `LOCKWELL_HOME` at a short folder (for example under `/tmp`) when you try things by
hand: the controller's socket path must fit in 103 bytes, and the macOS temp folder is too
long for it.

## 8. Test data

- Use synthetic fixtures only. `scripts/make_fixtures.py` generates deterministic test
  trees with a manifest of sizes and SHA-256 hashes, and can check a tree against a
  manifest. It needs Python 3.10 or later. Run
  `python scripts/make_fixtures.py --help` for its options.
- Keep test output under `tests/output/` or `scratch/`, which `.gitignore` excludes.
- Never commit real files, real passwords or anything copied from a real share.
- SMB tests need a disposable test share with no sensitive data.

## 9. Repository conventions

- Prose in docs, comments and user-facing strings: simple, direct language, contractions,
  digits for numbers, no em dashes or semicolons.
- No `todo!()`, `unimplemented!()` or placeholder bodies in finished code. Every `unsafe`
  block has a `SAFETY` comment.
- Never build shell command strings. Start processes with argument arrays.
- Secrets never appear in `Debug` output, logs, errors, files, environment variables or
  command-line arguments.
