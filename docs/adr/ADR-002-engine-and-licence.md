# ADR-002: Encryption engine and licence

- **Status:** Accepted for the licence route (2026-12-04): **Lockwell is open source
  under AGPL-3.0-or-later.** The engine choice stays as proposed until the WP0 spike items
  below are done on every target OS. Distribution waits for the remaining checklist in
  [licensing-gate.md](../licensing-gate.md).
- **Date:** 2026-12-04
- **Plan sections:** 3.1, 3.2, 4.2, 15, 16

## Context

Lockwell needs per-file encrypted storage with encrypted names, streaming random reads
and writes, a mountable decrypted view on 3 desktop OSes, password-based key wrapping,
key rewrap for password changes, and a recovery route that doesn't need Lockwell. The
product's value is the folder-first interaction, not a new cipher. Writing a new
encrypted filesystem to avoid a dependency is ruled out.

## Decision (as proposed by the plan)

**Use the Cryptomator vault format 8 through the upstream CryptoFS and cryptolib
libraries, in a small Java worker process, behind a replaceable engine interface.**

- The worker (`engine/cryptomator-worker`) uses upstream library APIs to initialise a
  vault, import and export trees, verify contents, rewrap the key and mount. It doesn't
  use the Cryptomator desktop app's vault management. The contract is
  [engine-worker-protocol.md](../engine-worker-protocol.md).
- Vault settings: format 8, cipher combo `SIV_GCM`, name shortening threshold 220,
  scrypt with upstream default parameters, a new 512-bit master key per item.
- Lockwell code never parses or changes encrypted files itself.
- The worker runs on a pinned JDK (currently Temurin 25 for development). A trimmed
  runtime or a verified native build may follow. Workers start only for an operation or
  an unlocked item.
- The upstream Cryptomator CLI is useful for prototyping mounts but isn't a complete
  create, rewrap and recovery API. It isn't the production integration.
- rclone crypt isn't used by default. Its writable VFS modes buffer decrypted data on
  disk, and cache-off mode has significant write limits. A future rclone backend would
  need safe writable semantics, durable encrypted staging and recovery, random per-item
  keys and a reviewed password-wrapping scheme. rclone's `obscure` isn't encryption.

### Spike exit criteria (WP0)

On each target OS, prove that the engine can: initialise a standard vault, read, write,
edit and delete files through a mount backed by SMB, unmount cleanly, unlock from another
OS, rewrap keys safely, and recover after a network interruption. Verify there's no
app-created persistent plaintext cache and measure idle and active footprint. If the
spike fails or licensing is rejected, stop and write an ADR comparing alternatives.

## Licensing (decided 2026-12-04)

- CryptoFS, cryptolib, integrations-api and fuse-nio-adapter are published under AGPLv3
  (CryptoFS also has a commercial option). jfuse is LGPL-3.0-or-later.
- **Decision: Lockwell as a whole is open source under AGPL-3.0-or-later** (option A in
  [licensing-gate.md](../licensing-gate.md)). The full licence text is in `LICENSE` at the
  repository root. The Rust crates' `license` field and `apps/desktop/package.json` say
  `AGPL-3.0-or-later`.
- Because the whole product ships under AGPLv3 terms, it doesn't matter whether the
  separate worker process makes the Rust and TypeScript code a separate work.
- Every distributed release must come with its complete corresponding source (a public
  tagged release with build scripts), the licence text and all notices. Anyone who gets a
  copy may change and redistribute it under the same licence.
- A closed-source or proprietary edition isn't possible without commercial licences for
  every AGPLv3 component, or a different engine.
- WinFsp's FLOSS exception covers an AGPLv3 Lockwell. macFUSE's own terms still need a
  check before it's bundled for macOS.
- No legal review has taken place. Get one before any paid, store or commercial
  distribution.
- Lockwell never uses Cryptomator branding.

## Consequences

- Vaults stay standard Cryptomator vaults, so upstream Cryptomator can open them for
  recovery ([recovery-runbook.md](../recovery-runbook.md)).
- Lockwell inherits the format's documented limits: metadata leakage, filename
  swapping within a directory, no detection of whole-vault rollback.
- A JVM worker adds memory and startup cost. No footprint claim is made until builds are
  measured.
- Lockwell's source is published under AGPL-3.0-or-later with every release.
- Format upgrades are never automatic. A backend change needs an equivalent published
  recovery route.

## Decision needed from the product owner

- [x] **Licence route:** Lockwell is open source under AGPL-3.0-or-later (2026-12-04).
- [ ] Legal review of the JDK bundling and each mount driver (WinFsp, macFUSE or FUSE-T,
      libfuse), needed before paid, store or commercial distribution.
- [ ] Approve the exact pinned versions of CryptoFS, cryptolib, the mount integrations and
      the Java runtime after the WP0 spike.
- [ ] Accept the JVM footprint, or fund a trimmed runtime or native build.
- [ ] Confirm the product name doesn't use or imply upstream branding.
