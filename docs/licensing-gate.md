# Licensing gate

**Status: open for free distribution since 2026-12-13.** The product owner chose option A
on 2026-12-04: Lockwell is open source under AGPL-3.0-or-later. Every item in the checklist
(section 6) is done except a legal review, which is only needed before any paid, store or
commercial distribution. Each release has to keep sections 3 and 6 true
([releasing.md](releasing.md)).

The AGPL's conditions apply to free copies too: they start when someone gives a copy to
someone else, whether or not they charge for it. Sections 3 and 6 are what meeting them
takes for Lockwell.

Lockwell's encryption engine is built on upstream Cryptomator libraries whose package
metadata declares the GNU Affero General Public License version 3 (AGPLv3). The plan
(section 3.2) makes a decision on the licence route a condition for any distribution. This
page records that decision, what it requires and what's left to do. It isn't legal advice.

Decision record: [ADR-002](adr/ADR-002-engine-and-licence.md). Component list:
[NOTICE.md](../NOTICE.md).

## 1. What was blocked until the checklist was done

Until every item in section 6 was ticked (2026-12-13), nobody shared any of these outside
the development team. They may be shared now, as long as each release carries its licence,
its notices and its source:

- the engine worker jar (`lockwell-worker.jar`). It's a shaded jar that
  contains the AGPLv3 libraries
- any Lockwell binary, installer, package or update
- any bundle of a Java runtime or mount driver with Lockwell
- test builds for outside testers, including "preview" or "beta" builds

Running a separate worker process doesn't make the question go away. The plan says so
explicitly: a separate process isn't an automatic exemption from licence obligations.

## 2. What was allowed meanwhile

- Development and testing inside the team, on team machines, with synthetic data.
- Downloading the upstream libraries through Maven for local builds.
- Writing Lockwell's own source code and publishing it. Lockwell's own licence is
  AGPL-3.0-or-later (the `LICENSE` file at the repository root, and the `license` field in
  the root `Cargo.toml` and in `apps/desktop/package.json`).

## 3. Components in question

| Component | Licence declared | Why it matters |
| --- | --- | --- |
| CryptoFS 2.12.1 | AGPL-3.0, with a commercial option advertised by its publisher | Core of the engine. Shaded into the worker jar |
| cryptolib 2.4.0 | AGPL-3.0 | Shaded into the worker jar |
| integrations-api 1.10.1 | AGPL-3.0 | Shaded into the worker jar |
| fuse-nio-adapter 7.1.0 | AGPL-3.0 | Shaded into the worker jar. Provides the mount integrations |
| jfuse 0.8.1 | LGPL-3.0-or-later | Shaded into the worker jar |
| Upstream Cryptomator CLI | AGPLv3 (per the plan) | Prototyping only. Not part of the build |
| Temurin JDK 25.0.5.1+2 | GPL-2.0 with Classpath Exception | Needed to run the worker. Every installer carries a runtime made from it with jlink, with its `legal` folder. NOTICE.md links its source |
| WinFsp 2.2 | GPLv3 with a FLOSS exception, commercial licence available | Windows mount driver. The Windows setup program carries its unchanged installer and runs it when the user agrees. NOTICE.md links its source |
| NSIS 3.13 and `nsis_tauri_utils` 0.5.3 | zlib/libpng (LZMA module: CPL-1.0 with a linking exception), MIT or Apache-2.0 | Built into the Windows setup program by the Tauri bundler. NOTICE.md links their source |
| macFUSE | BSD-style with an extra clause 4, plus BSD and APSL parts | macOS mount driver. Clause 4: "Redistributions in binary form, bundled with commercial software, are not allowed without specific prior written permission. This includes the automated download or installation or both of the binary form in the context of commercial software." Lockwell is free, so its guided download and install is allowed. Charging for Lockwell, or bundling it with something sold, needs the author's written permission first. Read from the macFUSE 5.5.0 package on 2026-12-06 |
| FUSE-T | Publisher's own terms | macOS mount driver option, off by default. Not reviewed |
| libfuse 3 | LGPL-2.1 | Linux mount library |

## 4. Questions for legal review

Option A answers questions 1 and 2 in practice: the whole product, worker and Rust and
TypeScript code together, is distributed under AGPLv3 terms, so it doesn't matter whether
they count as 1 work. The rest still need an answer before the matching kind of
distribution.

1. Is the worker, which links the AGPLv3 libraries in 1 JVM, a work based on them? If
   so, it has to be distributed under AGPLv3 or covered by a commercial licence.
2. Are the Rust controller, launcher and UI, which talk to the worker only through a
   JSON protocol over pipes, a separate work or part of a combined work?
3. Does a commercial licence exist for every AGPLv3 component the worker uses (not only
   CryptoFS), and do its terms fit Lockwell's distribution plans?
4. What notices and source offers are required for each component and each channel
   (direct download, OS stores, package repositories)?
5. Can a trimmed Java runtime be bundled, and what notices does that need? In practice:
   the Classpath Exception allows it, the runtime keeps its `legal` folder, and NOTICE.md
   links the exact source.
6. Can mount drivers be bundled or downloaded by the installer, or must users install them
   separately? macFUSE: downloaded and installed by the app at the user's request, allowed
   while Lockwell isn't commercial (table above). WinFsp: GPLv3 allows carrying its
   unchanged installer with a link to its source, and Lockwell is free software, so the
   FLOSS exception isn't even needed.
7. Does any app store (Mac App Store, Microsoft Store) conflict with the AGPLv3 terms?

## 5. Ways to open the gate

The product owner picked **option A** on 2026-12-04 (recorded in ADR-002). The other
options stay listed for reference:

| Option | What it means |
| --- | --- |
| A. Lockwell under AGPLv3 | Publish Lockwell's source (at least every part that counts as a derivative work) under AGPLv3, preserve notices, and offer source with every distribution |
| B. Commercial licences | Obtain commercial licences for every AGPLv3 component the worker uses. Lockwell can then choose its own licence |
| C. Different engine | Replace the engine with an approved alternative that passes the same safety criteria (plan section 3.2). Needs a new ADR, a new recovery route and a new spike |

## 6. Checklist to open the gate

- [ ] Legal review answered the questions in section 4 (needed before any paid, store or
  commercial distribution, not for a free source release).
- [x] The product owner chose an option in section 5 (A, 2026-12-04) and ADR-002 is
  Accepted.
- [x] Lockwell's own licence is chosen: AGPL-3.0-or-later. It replaced
  the earlier pending licence placeholder, and the full text is in `LICENSE`.
- [x] Exact versions of every engine, runtime and driver component are pinned and listed
  (2026-12-13). The engine libraries in `pom.xml` with SHA-256 checks, the Java runtime
  (Temurin 25.0.5.1+2) and its SHA-256 per OS in `.github/workflows/release.yml`, WinFsp 2.2
  and its SHA-256 in `scripts/build-installer.ps1`, macFUSE 5.5.0 and its SHA-256 in
  `apps/desktop/src-tauri/src/macfuse.rs`, and NSIS 3.13
  through the exact Tauri CLI version in `apps/desktop/package-lock.json`. NOTICE.md lists
  them all.
- [x] A release SBOM is generated and checked against the approved licence list
  (2026-12-13). Every release carries the Java worker's CycloneDX SBOM, resolved by Maven
  from the tag, and an SPDX SBOM from GitHub's dependency graph. CI's cargo-deny job checks
  every Rust crate's licence against the allow list in `deny.toml`. The Java worker's
  components are pinned, and NOTICE.md lists each one's licence.
- [x] NOTICE.md and any in-app notices are complete and reviewed (2026-12-13). Every
  installer carries NOTICE.md with `LICENSE.txt`. Settings in the desktop app has an About
  section with the version, a copyright line, the no-warranty line and the licence name,
  and keys that open the licence and the source code of that exact version's tag.
- [x] A source offer process exists: every release has a public tag with the complete
  corresponding source, including build scripts (2026-12-13). The repository is public, and
  `.github/workflows/release.yml` builds each release from its version tag
  ([releasing.md](releasing.md)). NOTICE.md links the source of every third-party
  component the installers carry.
- [x] No Cryptomator branding is used in Lockwell's name, icons or text (checked
  2026-12-13). The app, installer and file manager text, the icons and the name were
  searched. Cryptomator appears only in technical names the vault format needs (such as
  `masterkey.cryptomator`), in notices and docs as the upstream source, and in factual
  statements that a locked item opens in Cryptomator too.
- [x] Status at the top of this page says distribution is open, with the date
  (2026-12-13).
