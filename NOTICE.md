# Notices

## Licence and distribution status

**Lockwell is open source under the GNU Affero General Public License, version 3 or (at
your option) any later version (AGPL-3.0-or-later).** The full text is in
[LICENSE](LICENSE). The product owner chose this on 2026-12-04, recorded in
[ADR-002](docs/adr/ADR-002-engine-and-licence.md).

Lockwell isn't released yet. Binaries, installers and the worker jar may be distributed
once the remaining checklist in [docs/licensing-gate.md](docs/licensing-gate.md) is done:
an SBOM, complete notices, the complete corresponding source for every release, and a
branding check.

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
| `org.cryptomator:cryptofs` | 2.8.0 | AGPL-3.0 | Encrypted filesystem, vault format 8 |
| `org.cryptomator:cryptolib` | 2.2.0 | AGPL-3.0 | Cryptographic primitives, key files |
| `org.cryptomator:integrations-api` | 1.10.1 | AGPL-3.0 | Mount service interface |
| `org.cryptomator:fuse-nio-adapter` | 7.0.1 | AGPL-3.0 | Mount providers (FUSE and WinFsp) |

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
| `com.google.dagger:dagger` | resolved through cryptofs | Apache-2.0 |
| `com.google.guava:guava` and its annotation dependencies | resolved through cryptofs and cryptolib | Apache-2.0 (checker-qual: MIT) |
| `com.google.code.gson:gson` | resolved through cryptolib | Apache-2.0 |
| `com.fasterxml.jackson.core:jackson-databind` | resolved through integrations-api | Apache-2.0 |

Test and build-only dependencies (JUnit 5, Maven plugins) aren't shipped.

The exact resolved list comes from Maven:

```powershell
mvn -B dependency:list -f engine\cryptomator-worker\pom.xml
```

### Runtime and drivers (not part of this repository)

| Component | Licence | Notes |
| --- | --- | --- |
| Eclipse Temurin JDK 25 (OpenJDK) | GPL-2.0 with Classpath Exception | Development runtime. Whether and how a runtime is bundled is open (ADR-002, ADR-008) |
| WinFsp | Published by its author under GPLv3 with a FLOSS exception, with a commercial licence available | Windows mount driver. Installed separately |
| macFUSE | Licence terms set by its publisher. Needs review | macOS mount driver option |
| FUSE-T | Licence terms set by its publisher. Needs review | macOS mount driver option |
| libfuse 3 | LGPL-2.1 (library) | Linux mount library. Installed by the OS package manager |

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

- CryptoFS: <https://github.com/cryptomator/cryptofs>
- cryptolib: <https://github.com/cryptomator/cryptolib>
- integrations-api: <https://github.com/cryptomator/integrations-api>
- fuse-nio-adapter: <https://github.com/cryptomator/fuse-nio-adapter>
- jfuse: <https://github.com/cryptomator/jfuse>

Every Lockwell release preserves these notices and comes with the complete
corresponding source of Lockwell and of the AGPLv3 components, as the licence requires.
