# Touch ID unlock helper (macOS)

`lockwell-touchid` does the Secure Enclave and Touch ID work for the desktop app's optional
Touch ID unlock ([ADR-005](../../docs/adr/ADR-005-password-and-recovery-threat-model.md)). The
app starts it for each request. Secrets travel only on its stdin and stdout.

| Command | Input on stdin | Output | Touch ID |
| --- | --- | --- | --- |
| `status` | nothing | `{"available": bool}`: a fingerprint is enrolled and there's a Secure Enclave | no |
| `seal` | `{"aad", "secret"}` | a sealed record: the Secure Enclave key's wrapped form, an ephemeral public key, a salt and an AES-GCM box | no |
| `open` | `{"aad", "reason", "sealed"}` | `{"secret"}` | yes: "Lockwell is trying to `<reason>`" |

Exit status: 0 done, 2 cancelled, 3 the seal can't be opened any more (forget it), 4 Touch ID
isn't available now, 1 anything else.

Sealing is ECIES: an ephemeral P-256 key agrees with the Secure Enclave key's public half,
HKDF-SHA256 derives an AES-256-GCM key, and the item's identity (`aad`) is authenticated with
the box. The Secure Enclave key needs Touch ID with the fingerprints enrolled when it was made
(`biometryCurrentSet`), works only while the Mac is unlocked and never leaves it.

| File | What it is |
| --- | --- |
| `TouchIdSeal.swift` | Sealing and opening, generic over the key, so tests can use software keys |
| `main.swift` | The command-line helper: Secure Enclave keys and the Touch ID prompt |
| `tests/main.swift` | Checks for `TouchIdSeal`: round trip, wrong key, wrong item, any change to the record |

`scripts/bundle-macos.sh` runs the checks and builds the helper into
`Lockwell.app/Contents/MacOS`. Run the checks alone with:

```bash
swiftc native/macos-touchid/TouchIdSeal.swift native/macos-touchid/tests/main.swift -o /tmp/touchid-checks && /tmp/touchid-checks
```

The desktop side is `apps/desktop/src-tauri/src/touch_id.rs` (storage and the helper) and the
`TouchIdFollowUp` in `desktop.rs` (seal after an opted-in unlock, reseal after a password
change, forget after remove protection, when the setting is turned off, or when a complete
list of known items no longer has the item). The desktop app keeps the sealed record with the
SHA-256 of the item's key file, and forgets a seal whose key file changed (a password changed
elsewhere) before it starts the helper. It writes the `seal` request and reads the `open`
answer in buffers made in advance and wiped after use, so the exchange leaves no unwiped copy
of the password in the app. The helper is a separate process that ends right after each
request. The Touch ID prompt itself can only be tested by hand.
