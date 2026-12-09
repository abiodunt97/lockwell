# Lockwell tests

This folder holds the test suites that span more than one crate, plus the tools and
environments they need. The layout follows plan section 12. Unit tests live next to
the code: in each Rust crate (`crates/*/src`, `crates/*/tests`) and in the Java worker
(`engine/cryptomator-worker/src/test`).

Two rules apply to everything here:

- **Synthetic data only.** Fixtures are generated, never copied from real folders. No
  real names, real files or real credentials, anywhere.
- **Disposable locations only.** Tests write to fresh temporary folders or to a
  disposable test share. Never point a test at a folder or share that holds real data.
  Several suites delete and encrypt files on purpose.

## Layout

| Folder | What it covers | Runs where | Status |
| --- | --- | --- | --- |
| [`fixtures/`](fixtures/README.md) | Tests for `scripts/make_fixtures.py`, the deterministic synthetic tree generator that every other suite uses as input. | CI on all 3 OSes, and locally. | In place. |
| `integration/` | Cross-crate Rust tests: descriptor, storage, engine client and real worker, operations and recovery, working together on local temporary folders. | CI on all 3 OSes (`cargo test`). | Not started. Crate-level tests already run in CI. |
| [`smb/`](smb/README.md) | A disposable Samba share (Docker), NAS-like `smb.conf`, and how to mount it from Windows, Linux and macOS. | Developer machines and the test lab. Not in CI. | The share ran from macOS 26 and from the Linux CIFS client (2026-12-08 and 2026-12-09). `LOCKWELL_SMB_DIR` runs 1 worker mount test and 2 storage tests against it. A full SMB suite isn't started. |
| `interoperability/` | AC-05: create on one OS, edit on another, reopen on a third, over the same SMB package and password. Compares content hashes with fixture manifests. | Test lab: 3 machines (Windows, macOS, Linux) and 1 share. | Not started. |
| [`fault-injection/`](fault-injection/README.md) | Interruption at every journal phase: process kill, I/O errors, full disk, SMB disconnect. No verified copy may be lost. | CI for local fault points, test lab for SMB and power loss. | Local fault points in place: the crash matrix in `crates/operations` stops every workflow at every phase, in CI on all 3 OSes. SMB, full disk and power loss not started. |
| [`e2e/`](e2e/README.md) | Full user flows through the native file manager, plus the AC-01 to AC-24 checklist. | Test lab and manual runs, per OS. | `run_e2e.ps1` drives the real CLI and worker on Windows (38 of 38 scenarios on 2026-12-05, not run since). The file manager flows aren't started. |

## What runs where

### Every push and pull request (GitHub Actions, `.github/workflows/ci.yml`)

On `windows-2025`, `macos-15` and `ubuntu-24.04`:

1. `cargo fmt --all --check`
2. `cargo clippy --workspace --all-targets --all-features --locked -- -D warnings`
3. `mvn -B -ntp verify` in `engine/cryptomator-worker` (Java worker build and unit tests)
4. `cargo test --workspace --all-features --locked` with the real worker (see the
   variables below) and `LOCKWELL_REQUIRE_WORKER=1`
5. Fixture generator tests, then a small fixture generated and verified

Also on every OS: the desktop frontend's build and Vitest tests. On `macos-15`: the Finder
extension's and the Touch ID helper's own checks. The worker is built with
`scripts/build-worker.sh`, which checks every Maven artifact against its pinned SHA-256.

Mounts: Ubuntu mounts vaults with FUSE 3, which the runner has. The Windows job installs
WinFsp from a pinned download first (that step hasn't run yet). The macOS runners have no
macFUSE, so FSKit mounts are tested only on a developer's Mac.

On `ubuntu-24.04` only: `cargo deny check` (advisories, licences, sources, bans, settings
in `deny.toml`), the dependency age check, and an SBOM job (`cargo cyclonedx`, and the
CycloneDX Maven plugin through `scripts/build-worker.sh --sbom`) that's allowed to fail
until it's reviewed.

Not in CI: SMB, interoperability, the desktop app's Playwright tests, native shell flows,
`tests/e2e/run_e2e.ps1` and the `large` fixture profile.

### Locally

Set up the shell first. It puts Cargo and the portable JDK 25 on PATH and sets the
worker variables:

```powershell
. .\scripts\dev-env.ps1          # Windows PowerShell 5.1 or PowerShell 7
.\scripts\build-worker.ps1
```

```sh
. scripts/dev-env.sh             # bash or zsh, Linux, macOS or Git Bash
bash scripts/build-worker.sh
```

Then:

```sh
cargo test --workspace --all-features
python -m unittest discover -s tests/fixtures -v
```

### Real-worker variables

| Variable | Meaning |
| --- | --- |
| `LOCKWELL_JAVA` | Absolute path of the `java` executable (JDK 25 or later) used to start the worker. |
| `LOCKWELL_WORKER_JAR` | Absolute path of `engine/cryptomator-worker/target/lockwell-worker.jar`. |
| `LOCKWELL_REQUIRE_WORKER` | `1` means real-worker tests must fail, not skip, when the worker can't be started. CI sets it. |

`crates/engine-api` reads the first 2 variables. When a variable is set it must name an
existing absolute file, or worker discovery fails with `DEPENDENCY_MISSING`. So build
the worker before running real-worker tests.

### Test lab and manual runs

The SMB, interoperability, fault-injection (SMB and power-loss parts) and e2e suites
need real machines, a mounted share and the mount drivers. Each folder's README says
what it needs. Results from the lab count as release evidence only when the OS, driver,
engine and Samba (or NAS firmware) versions are recorded with them.

## Fixtures

Generate a tree and its manifest, then check any copy of the tree against it:

```sh
python scripts/make_fixtures.py --out /tmp/fx --profile small --seed 1
python scripts/make_fixtures.py --verify /tmp/fx/tree /tmp/fx/manifest.json
```

Profiles: `small` (369 files, about 4 MB, CI), `medium` (5,069 files, about 183 MB,
local), `large` (50,069 files, about 2.8 GB, lab). See [fixtures/README.md](fixtures/README.md) for the cases and the verify
options.
