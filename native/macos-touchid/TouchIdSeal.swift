import CryptoKit
import Foundation

/// A key that can agree on a shared secret: a Secure Enclave key in use, a software key in tests.
protocol AgreementKey {
    var publicKey: P256.KeyAgreement.PublicKey { get }
    func sharedSecretFromKeyAgreement(with publicKeyShare: P256.KeyAgreement.PublicKey) throws -> SharedSecret
}

extension P256.KeyAgreement.PrivateKey: AgreementKey {}
extension SecureEnclave.P256.KeyAgreement.PrivateKey: AgreementKey {}

/// A password sealed for 1 item on 1 Mac. `key` is the Secure Enclave key's wrapped form,
/// usable only by this Mac's Secure Enclave and only after Touch ID. The rest is ECIES: an
/// ephemeral P-256 public key, an HKDF salt and an AES-GCM box (nonce, ciphertext, tag).
struct SealedSecret: Codable, Equatable {
    var v: Int = 1
    var key: Data
    var ephemeral: Data
    var salt: Data
    var box: Data
}

enum TouchIdSeal {
    static let info = Data("lockwell touch id v1".utf8)

    enum Failure: Error {
        case unsupportedVersion
    }

    /// Seals `secret` so that only `recipient`'s private key opens it, bound to `aad` (the
    /// item's identity). Uses only the public key: no Touch ID.
    static func seal(_ secret: Data, to recipient: P256.KeyAgreement.PublicKey, aad: Data, keyBlob: Data) throws -> SealedSecret {
        let ephemeral = P256.KeyAgreement.PrivateKey()
        let shared = try ephemeral.sharedSecretFromKeyAgreement(with: recipient)
        let salt = SymmetricKey(size: .bits256).withUnsafeBytes { Data($0) }
        let key = shared.hkdfDerivedSymmetricKey(using: SHA256.self, salt: salt, sharedInfo: info, outputByteCount: 32)
        let box = try AES.GCM.seal(secret, using: key, authenticating: aad)
        guard let combined = box.combined else { throw CryptoKitError.incorrectParameterSize }
        return SealedSecret(key: keyBlob, ephemeral: ephemeral.publicKey.x963Representation, salt: salt, box: combined)
    }

    /// Opens a sealed secret with the private key. With a Secure Enclave key this is where
    /// Touch ID is needed. Throws for a wrong key, a different `aad` or any change to the box.
    static func open(_ sealed: SealedSecret, with key: AgreementKey, aad: Data) throws -> Data {
        guard sealed.v == 1 else { throw Failure.unsupportedVersion }
        let ephemeral = try P256.KeyAgreement.PublicKey(x963Representation: sealed.ephemeral)
        let shared = try key.sharedSecretFromKeyAgreement(with: ephemeral)
        let symmetric = shared.hkdfDerivedSymmetricKey(using: SHA256.self, salt: sealed.salt, sharedInfo: info, outputByteCount: 32)
        return try AES.GCM.open(AES.GCM.SealedBox(combined: sealed.box), using: symmetric, authenticating: aad)
    }
}
