# Notices

## Licence and distribution status

**Lockwell is open source under the GNU Affero General Public License, version 3 or (at
your option) any later version (AGPL-3.0-or-later).** The full text is in
[LICENSE](LICENSE), and in `LICENSE.txt` beside the installed app. The app's Settings
show it too, under About. The product owner chose this on 2026-12-04, recorded in
[ADR-002](docs/adr/ADR-002-engine-and-licence.md).

Binaries, installers and the worker jar may be distributed since 2026-12-13, when the
checklist in [docs/licensing-gate.md](docs/licensing-gate.md) was done. Each release comes
with its licence, these notices and its complete source ([docs/releasing.md](docs/releasing.md)).
No release has been published yet.

The product owner chose the name "Lockwell" on 2026-12-04
([ADR-009](docs/adr/ADR-009-product-name.md)). Lockwell isn't affiliated with or endorsed
by Cryptomator, Skymatic or Lockwell Inc, and doesn't use their branding.

## Third-party components

The licences of Maven and Rust packages below are taken from their published package
metadata (Maven POM files and `cargo metadata`). The licences of the Java runtime and the
mount drivers are as their publishers describe them and must be checked against the exact
versions used. None of this has had legal review. The full, exact list for a release has
to come from an SBOM generated for that release.

### AGPLv3 components in the engine worker

The engine worker (`engine/cryptomator-worker`) depends on these upstream Cryptomator
libraries. Their Maven metadata declares the **GNU Affero General Public License (AGPL)
version 3.0**. The worker build shades them into `lockwell-worker.jar`, so
that jar contains AGPLv3 code.

| Component | Version pinned in `pom.xml` | Licence declared | Role |
| --- | --- | --- | --- |
| `org.cryptomator:cryptofs` | 2.12.1 | AGPL-3.0 | Encrypted filesystem, vault format 8 |
| `org.cryptomator:cryptolib` | 2.4.0 | AGPL-3.0 | Cryptographic primitives, key files |
| `org.cryptomator:integrations-api` | 1.10.1 | AGPL-3.0 | Mount service interface |
| `org.cryptomator:fuse-nio-adapter` | 7.1.0 | AGPL-3.0 | Mount providers (FUSE and WinFsp) |

The publisher of CryptoFS also advertises a commercial licence. Lockwell doesn't use it:
Lockwell itself is AGPL-3.0-or-later, which is compatible with these libraries.

### Other components in the engine worker

| Component | Version | Licence declared |
| --- | --- | --- |
| `org.cryptomator:jfuse` and its platform modules | 0.8.1 (resolved through fuse-nio-adapter) | LGPL-3.0-or-later |
| `org.cryptomator:siv-mode` | resolved through cryptolib | MIT |
| `com.fasterxml.jackson.core:jackson-core` | 2.23.0 | Apache-2.0 |
| `org.slf4j:slf4j-api`, `org.slf4j:slf4j-simple` | 2.0.20 | MIT |
| `com.github.ben-manes.caffeine:caffeine` | 3.3.1 | Apache-2.0 |
| `com.auth0:java-jwt` | resolved through cryptofs | MIT |
| `com.google.dagger:dagger`, `jakarta.inject:jakarta.inject-api` | resolved through cryptofs | Apache-2.0 |
| `com.google.guava:guava` and its annotation dependencies | resolved through cryptolib | Apache-2.0 |
| `com.google.code.gson:gson` | resolved through cryptolib | Apache-2.0 |
| `com.fasterxml.jackson.core:jackson-databind` | resolved through integrations-api | Apache-2.0 |

Test and build-only dependencies (JUnit 5, Maven plugins) aren't shipped.

The exact resolved list comes from Maven. The option lets it use the plugin that prints the
list, whose hashes aren't pinned because the build never uses it:

```powershell
mvn -B dependency:list -f engine\cryptomator-worker\pom.xml "-Daether.artifactResolver.postProcessor.trustedChecksums.failIfMissing=false"
```

### Runtime and drivers (not part of this repository)

| Component | Licence | Notes |
| --- | --- | --- |
| Eclipse Temurin JDK 25.0.5.1+2 (OpenJDK) | GPL-2.0 with Classpath Exception | Every setup program carries a runtime made from it with jlink (ADR-008), unchanged apart from leaving out the modules the worker doesn't use. Its notices are in the runtime's `legal` folder. Source: `OpenJDK25U-jdk-sources_25.0.5.1_2.tar.gz` in the [Temurin 25.0.5.1+2 release](https://github.com/adoptium/temurin25-binaries/releases/tag/jdk-25.0.5.1%2B2) |
| WinFsp 2.2 | GPLv3 with a FLOSS exception, from its author, who also sells a commercial licence | Windows mount driver. The Windows setup program carries the unchanged WinFsp 2.2 installer (`winfsp-2.2.26323.msi`) and runs it when the user agrees. Source: the [v2.2 tag](https://github.com/winfsp/winfsp/tree/v2.2) |
| macFUSE 5.5 | BSD-style with an extra clause 4, plus BSD and APSL parts. Clause 4: "Redistributions in binary form, bundled with commercial software, are not allowed without specific prior written permission. This includes the automated download or installation or both of the binary form in the context of commercial software." | macOS mount driver. Lockwell doesn't carry it: the app downloads and installs it when the user clicks Install. Lockwell is free, so that's allowed. Charging for Lockwell, or bundling it with something sold, needs the author's written permission first. Read from the macFUSE 5.5.0 package on 2026-12-06 |
| FUSE-T | Licence terms set by its publisher. Not reviewed | macOS mount driver option, off by default. Not carried or downloaded by Lockwell |
| libfuse 3 | LGPL-2.1 (library) | Linux mount library. Installed by the OS package manager |

### Tools inside the Windows setup program

The Windows setup program is made with the Tauri NSIS bundler, which builds a small installer
program into it.

| Component | Version | Licence | Source |
| --- | --- | --- | --- |
| NSIS (the installer and uninstaller) | 3.13 | zlib/libpng. Its LZMA compression module is under the Common Public License 1.0, with an exception that leaves code linked to it under its own terms | [v313 tag](https://github.com/kichik/nsis/tree/v313) |
| `nsis_tauri_utils` (NSIS plug-in) | 0.5.3 | MIT or Apache-2.0 | [tauri-apps/nsis-tauri-utils](https://github.com/tauri-apps/nsis-tauri-utils) |

### Rust crates

The Rust workspace uses crates from crates.io. When this notice was written, every crate
in `Cargo.lock` declared a permissive licence: MIT, Apache-2.0 (some with the LLVM
exception), Zlib or Unlicense, mostly as "MIT OR Apache-2.0". `unicode-ident` and
`unicode-normalization` also include Unicode data under the Unicode-3.0 licence. The lock
file grows as WP1 adds crates, so check again before any release:

```powershell
cargo metadata --format-version 1 --locked
```

`rusqlite` with the `bundled` feature compiles SQLite into the binary. SQLite is in the
public domain.

## Upstream source

The tag of each version the worker uses:

- CryptoFS 2.12.1: <https://github.com/cryptomator/cryptofs/tree/2.12.1>
- cryptolib 2.4.0: <https://github.com/cryptomator/cryptolib/tree/2.4.0>
- integrations-api 1.10.1: <https://github.com/cryptomator/integrations-api/tree/1.10.1>
- fuse-nio-adapter 7.1.0: <https://github.com/cryptomator/fuse-nio-adapter/tree/7.1.0>
- jfuse 0.8.1: <https://github.com/cryptomator/jfuse/tree/0.8.1>

## Source for every release

Every Lockwell release preserves these notices and comes with the complete corresponding
source of Lockwell and of the AGPLv3 components, as the licence requires. Each release is a
GitHub release made from a version tag by `.github/workflows/release.yml`
([docs/releasing.md](docs/releasing.md)). The tag holds Lockwell's complete source and the
scripts that built the installers, and the release has GitHub's source archives beside the
installers. The AGPLv3 and LGPL libraries' source is at the tags above, and Maven Central
has a source jar for each of those versions. Each installer carries this file and
Lockwell's licence.
