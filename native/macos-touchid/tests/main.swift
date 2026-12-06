import CryptoKit
import Foundation

// Checks TouchIdSeal with software keys: no Secure Enclave and no Touch ID needed. Build and run:
//   swiftc native/macos-touchid/TouchIdSeal.swift native/macos-touchid/tests/main.swift -o <out> && <out>
// scripts/bundle-macos.sh runs it before it builds the helper.

var failures = 0

func check(_ ok: Bool, _ what: String) {
    if !ok {
        failures += 1
        print("FAIL: \(what)")
    }
}

func throwsError(_ body: () throws -> Void) -> Bool {
    do {
        try body()
        return false
    } catch {
        return true
    }
}

let owner = P256.KeyAgreement.PrivateKey()
let aad = Data("lockwell touch id v1|11111111-2222-4333-8444-555555555555".utf8)
let secret = Data("synthetic password é 🔐".utf8)
let sealed = try TouchIdSeal.seal(secret, to: owner.publicKey, aad: aad, keyBlob: Data([1, 2, 3]))

check((try? TouchIdSeal.open(sealed, with: owner, aad: aad)) == secret, "the owner opens it")
check(sealed.key == Data([1, 2, 3]), "the key blob is kept as given")
check(!sealed.box.contains(secret), "the box doesn't hold the password in the clear")
check(sealed.salt.count == 32 && sealed.ephemeral.count == 65, "a 32-byte salt and an uncompressed P-256 point")

let again = try TouchIdSeal.seal(secret, to: owner.publicKey, aad: aad, keyBlob: Data())
check(again.box != sealed.box && again.ephemeral != sealed.ephemeral, "every seal is different")

check(throwsError { _ = try TouchIdSeal.open(sealed, with: P256.KeyAgreement.PrivateKey(), aad: aad) }, "another key can't open it")
check(throwsError { _ = try TouchIdSeal.open(sealed, with: owner, aad: Data("another item".utf8)) }, "another item's identity can't open it")
var tampered = sealed
tampered.box[tampered.box.count - 1] ^= 1
check(throwsError { _ = try TouchIdSeal.open(tampered, with: owner, aad: aad) }, "a changed box doesn't open")
var salted = sealed
salted.salt[0] ^= 1
check(throwsError { _ = try TouchIdSeal.open(salted, with: owner, aad: aad) }, "a changed salt doesn't open")
var future = sealed
future.v = 2
check(throwsError { _ = try TouchIdSeal.open(future, with: owner, aad: aad) }, "an unknown version is refused")

let encoded = try JSONEncoder().encode(sealed)
check((try? JSONDecoder().decode(SealedSecret.self, from: encoded)) == sealed, "the JSON form round-trips")

if failures > 0 {
    print("\(failures) check(s) failed")
    exit(1)
}
print("TouchIdSeal: all checks passed")
