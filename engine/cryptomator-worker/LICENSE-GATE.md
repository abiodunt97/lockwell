# License gate

**Status: DECIDED. Lockwell is open source under AGPL-3.0-or-later (2026-12-04, ADR-002).**

**Distribution: open since 2026-12-13**, when the checklist in `docs/licensing-gate.md` was
done. The worker jar may be shared inside a Lockwell release, which carries the licence,
the notices, an SBOM and the complete source (`docs/releasing.md`).

## Why

The worker bundles these libraries into one shaded jar and runs them in one JVM:

| Library | Version | License (as declared in its POM) |
| --- | --- | --- |
| org.cryptomator:cryptofs | 2.12.1 | GNU AGPL v3.0 |
| org.cryptomator:cryptolib | 2.4.0 | GNU AGPL v3.0 |
| org.cryptomator:integrations-api | 1.10.1 | GNU AGPL v3.0 |
| org.cryptomator:fuse-nio-adapter | 7.1.0 | GNU AGPL v3.0 |
| org.cryptomator:jfuse (and its platform modules) | 0.8.1 | LGPL-3.0-or-later |

The upstream project also offers a commercial license for cryptofs. Running the worker as a
separate process from the Rust controller isn't an automatic exemption from these terms.

## What the approval must cover

- The exact libraries and versions above, and any later version bump.
- Bundling: the shaded (fat) jar, the bundled JVM runtime, and how the controller starts the
  worker.
- The mount components each platform needs (WinFsp, macFUSE, FUSE-T, libfuse 3) and their
  own license and redistribution terms.
- Whether Lockwell source must be published, and how notices and license texts ship
  (see `THIRD-PARTY-NOTICES.md`).
- Or, instead of all of this, a commercial license or an approved alternative engine.

## Still true for every release

- Each release keeps the checklist in `docs/licensing-gate.md` true: pinned versions, an
  SBOM, the notices, the source at the release tag.
- No upstream branding in Lockwell code, names or UI. The Java package is
  `dev.lockwell.worker`.
- A paid, store or commercial release needs a legal review first.

Decision recorded in ADR-002 on 2026-12-04 by the product owner: option A, AGPL-3.0-or-later.
