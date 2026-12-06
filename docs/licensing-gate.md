# Licensing gate

**Status: decided on 2026-12-04. The product owner chose option A: Lockwell is open
source under AGPL-3.0-or-later.** Distribution is allowed once the remaining items in the
checklist (section 6) are done: SBOM, complete notices, a source offer for every release
and a branding check. No legal review has taken place. Get one before any paid, store or
commercial distribution.

Lockwell's encryption engine is built on upstream Cryptomator libraries whose package
metadata declares the GNU Affero General Public License version 3 (AGPLv3). The plan
(section 3.2) makes a decision on the licence route a condition for any distribution. This
page records that decision, what it requires and what's left to do. It isn't legal advice.

Decision record: [ADR-002](adr/ADR-002-engine-and-licence.md). Component list:
[NOTICE.md](../NOTICE.md).

## 1. What stays blocked until the checklist is done

Until every item in section 6 is ticked, nobody shares any of these outside the
development team:

- the engine worker jar (`lockwell-worker.jar`). It's a shaded jar that
  contains the AGPLv3 libraries
- any Lockwell binary, installer, package or update
- any bundle of a Java runtime or mount driver with Lockwell
- test builds for outside testers, including "preview" or "beta" builds

Running a separate worker process doesn't make the question go away. The plan says so
explicitly: a separate process isn't an automatic exemption from licence obligations.

## 2. What's allowed meanwhile

- Development and testing inside the team, on team machines, with synthetic data.
- Downloading the upstream libraries through Maven for local builds.
- Writing Lockwell's own source code and publishing it. Lockwell's own licence is
  AGPL-3.0-or-later (the `LICENSE` file at the repository root, and the `license` field in
  the root `Cargo.toml` and in `apps/desktop/package.json`).

## 3. Components in question

| Component | Licence declared | Why it matters |
| --- | --- | --- |
| CryptoFS 2.8.0 | AGPL-3.0, with a commercial option advertised by its publisher | Core of the engine. Shaded into the worker jar |
| cryptolib 2.2.0 | AGPL-3.0 | Shaded into the worker jar |
| integrations-api 1.10.1 | AGPL-3.0 | Shaded into the worker jar |
| fuse-nio-adapter 7.1.0 | AGPL-3.0 | Shaded into the worker jar. Provides the mount integrations |
| jfuse 0.8.1 | LGPL-3.0-or-later | Shaded into the worker jar |
| Upstream Cryptomator CLI | AGPLv3 (per the plan) | Prototyping only. Not part of the build |
| Temurin JDK 25 | GPL-2.0 with Classpath Exception | Needed to run the worker. Bundling is open |
| WinFsp | GPLv3 with a FLOSS exception, commercial licence available | Windows mount driver |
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
5. Can a trimmed Java runtime be bundled, and what notices does that need?
6. Can mount drivers be bundled or downloaded by the installer, or must users install them
   separately? macFUSE: downloaded and installed by the app at the user's request, allowed
   while Lockwell isn't commercial (table above). WinFsp is open.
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
- [ ] Exact versions of every engine, runtime and driver component are pinned and listed.
- [ ] A release SBOM is generated and checked against the approved licence list.
- [ ] NOTICE.md and any in-app notices are complete and reviewed (an About screen in the
  desktop app should show the licence and a link to the source).
- [ ] A source offer process exists: every release has a public tag with the complete
  corresponding source, including build scripts.
- [ ] No Cryptomator branding is used in Lockwell's name, icons or text.
- [ ] Status at the top of this page says distribution is open, with the date.
