# Architecture decision records

The implementation plan (section 16) requires ADR-001 to ADR-008. Each records the
decision the plan proposes, its consequences and the questions the product owner has to
answer. ADR-009 records the product name and ADR-010 what happens to the original after a
lock. ADR-002 is Accepted for the licence route, and ADR-009 and ADR-010 are Accepted. The
others are **Proposed**.

| ADR | Title | Status | Blocks |
| --- | --- | --- | --- |
| [ADR-001](ADR-001-package-launcher-and-ux.md) | Package, launcher and UX | Proposed | Release gate 1, UI work |
| [ADR-002](ADR-002-engine-and-licence.md) | Encryption engine and licence | Licence route Accepted (AGPL-3.0-or-later). Engine proposed | Release gate 2, **all distribution** |
| [ADR-003](ADR-003-storage-capability-and-coordination.md) | Storage capabilities and coordination guarantees | Proposed | Writable SMB use |
| [ADR-004](ADR-004-native-integration-and-platform-matrix.md) | Native integration and supported platform matrix | Proposed | WP4, release gate 7 |
| [ADR-005](ADR-005-password-and-recovery-threat-model.md) | Password and recovery threat model | Proposed | Release gate 3 |
| [ADR-006](ADR-006-conversion-and-crash-recovery.md) | Conversion and crash-recovery protocol | Proposed | WP2, use on real data |
| [ADR-007](ADR-007-file-primary-content-and-sidecars.md) | Protected file primary content and sidecars | Proposed | WP7, release gate 8 |
| [ADR-008](ADR-008-distribution-signing-and-updates.md) | Distribution, signing and update policy | Proposed | WP6, release gate 7 |
| [ADR-009](ADR-009-product-name.md) | Product name: Lockwell | Accepted (2026-12-04) | Nothing |
| [ADR-010](ADR-010-original-cleanup-default.md) | What happens to the original after a lock | Accepted (2026-12-05) | Nothing |

## Format

Each ADR has: status, context, decision (as the plan proposes it), consequences, and a
list headed **Decision needed from the product owner**. When an ADR is approved, change
its status to Accepted, add the date and who approved it, and record any change to the
proposed decision in the ADR itself.

## Release gates (plan section 16)

1. The product owner accepts the Option A representation and move semantics (ADR-001).
2. Backend licences, driver policies and versions are approved (ADR-002, ADR-004).
3. The threat model and implementation have been reviewed (ADR-005,
   [threat-model.md](../threat-model.md)).
4. Acceptance criteria AC-01 to AC-24 pass on the declared baseline and the real NAS.
5. No unresolved critical or high-impact security or data-loss issues.
6. Independent recovery and backup restore have been demonstrated
   ([recovery-runbook.md](../recovery-runbook.md)).
7. The installer is signed and OS-specific limitations are documented (ADR-008,
   [limitations.md](../limitations.md)).
8. The protected-file gates pass before the full initial release (ADR-007).

A failed security or data-safety gate blocks release. It isn't deferred polish.
