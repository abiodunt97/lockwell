import CryptoKit
import Foundation
import LocalAuthentication
import Security

// lockwell-touchid: Touch ID for Lockwell's desktop app on macOS (docs/adr/ADR-005).
//
//   lockwell-touchid status   prints {"available": true|false}
//   lockwell-touchid seal     stdin {"aad": ..., "secret": ...}, prints a SealedSecret. No prompt.
//   lockwell-touchid open     stdin {"aad": ..., "reason": ..., "sealed": SealedSecret}, asks for
//                             Touch ID, prints {"secret": ...}
//
// Secrets travel only on stdin and stdout, never in arguments. Exit status: 0 done,
// 2 the user cancelled, 3 the seal can't be opened any more (fingerprints changed, another Mac
// or a damaged file: forget it), 4 Touch ID isn't available now, 1 anything else. A short
// reason, never a secret, goes to stderr.

struct SealRequest: Decodable {
    let aad: String
    let secret: String
}

struct OpenRequest: Decodable {
    let aad: String
    let reason: String
    let sealed: SealedSecret
}

struct Status: Encodable {
    let available: Bool
}

struct Opened: Encodable {
    let secret: String
}

func finish(_ status: Int32, _ message: String) -> Never {
    FileHandle.standardError.write(Data((message + "\n").utf8))
    exit(status)
}

func emit<T: Encodable>(_ value: T) {
    guard let data = try? JSONEncoder().encode(value) else { finish(1, "couldn't encode the answer") }
    FileHandle.standardOutput.write(data)
}

func input<T: Decodable>(_ type: T.Type) -> T {
    let data = FileHandle.standardInput.readDataToEndOfFile()
    guard let value = try? JSONDecoder().decode(type, from: data) else { finish(1, "the request isn't valid") }
    return value
}

/// Touch ID with at least 1 fingerprint, and a Secure Enclave.
func biometricsAvailable() -> Bool {
    var error: NSError?
    return SecureEnclave.isAvailable && LAContext().canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &error)
}

/// A new Secure Enclave key that works only while this Mac is unlocked, never leaves it, and
/// needs Touch ID with the fingerprints enrolled now: adding or removing one ends it.
func newKey() throws -> SecureEnclave.P256.KeyAgreement.PrivateKey {
    var error: Unmanaged<CFError>?
    guard let access = SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
                                                       [.privateKeyUsage, .biometryCurrentSet], &error) else {
        throw error?.takeRetainedValue() ?? CryptoKitError.incorrectParameterSize
    }
    return try SecureEnclave.P256.KeyAgreement.PrivateKey(accessControl: access)
}

let command = CommandLine.arguments.dropFirst().first ?? ""
switch command {
case "status":
    emit(Status(available: biometricsAvailable()))

case "seal":
    let request = input(SealRequest.self)
    guard biometricsAvailable() else { finish(4, "Touch ID isn't available on this Mac") }
    do {
        let key = try newKey()
        let sealed = try TouchIdSeal.seal(Data(request.secret.utf8), to: key.publicKey, aad: Data(request.aad.utf8),
                                          keyBlob: key.dataRepresentation)
        emit(sealed)
    } catch {
        finish(1, "couldn't seal the password")
    }

case "open":
    let request = input(OpenRequest.self)
    let context = LAContext()
    context.localizedFallbackTitle = ""
    var policyError: NSError?
    guard context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &policyError) else {
        finish(4, "Touch ID isn't available now")
    }
    // Ask first, so a cancel is told apart from a seal that no longer opens.
    let asked = DispatchSemaphore(value: 0)
    var answer: Error?
    var allowed = false
    context.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, localizedReason: request.reason) { ok, error in
        allowed = ok
        answer = error
        asked.signal()
    }
    asked.wait()
    if !allowed {
        switch (answer as? LAError)?.code {
        case .userCancel?, .appCancel?, .systemCancel?, .userFallback?:
            finish(2, "cancelled")
        case .biometryLockout?, .biometryNotAvailable?, .biometryNotEnrolled?:
            finish(4, "Touch ID isn't available now")
        default:
            finish(1, "Touch ID didn't confirm")
        }
    }
    do {
        let key = try SecureEnclave.P256.KeyAgreement.PrivateKey(dataRepresentation: request.sealed.key,
                                                                  authenticationContext: context)
        let secret = try TouchIdSeal.open(request.sealed, with: key, aad: Data(request.aad.utf8))
        guard let text = String(data: secret, encoding: .utf8) else { finish(3, "the sealed password is damaged") }
        emit(Opened(secret: text))
    } catch {
        finish(3, "the seal can't be opened on this Mac any more")
    }

default:
    finish(1, "usage: lockwell-touchid status|seal|open")
}
