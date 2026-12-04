#if canImport(CryptoKit) && (os(iOS) || os(macOS))
import Foundation
import Security
import CryptoKit

/// Software keys protected at rest by the data-protection Keychain, not Secure Enclave keys.
/// Add-only storage; callers retain trusted public fingerprints and manage rotation.
public struct KeychainKeyStore: Sendable {
    private let service: String
    public init(service: String) throws {
        guard !service.isEmpty, service.utf8.count <= 255 else { throw QuantumShieldError.invalidKey }
        self.service = service
    }
    private func query(_ fingerprint: Data, role: String) -> [String: Any] {
        let account = role + ":" + fingerprint.map { String(format: "%02x", $0) }.joined()
        return [kSecClass as String: kSecClassGenericPassword,
                kSecAttrService as String: service, kSecAttrAccount as String: account,
                kSecUseDataProtectionKeychain as String: true,
                kSecAttrSynchronizable as String: false]
    }
    private func add(_ seed: Data, fingerprint: Data, role: String) throws {
        var q = query(fingerprint, role: role)
        q[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        q[kSecValueData as String] = seed
        let status = SecItemAdd(q as CFDictionary, nil)
        guard status == errSecSuccess else { throw QuantumShieldError.storageFailure(status) }
    }
    private func load(_ fingerprint: Data, role: String) throws -> Data {
        var q = query(fingerprint, role: role)
        q[kSecReturnData as String] = true
        q[kSecMatchLimit as String] = kSecMatchLimitOne
        var result: CFTypeRef?
        let status = SecItemCopyMatching(q as CFDictionary, &result)
        guard status == errSecSuccess else { throw QuantumShieldError.storageFailure(status) }
        guard let data = result as? Data else { throw QuantumShieldError.invalidKey }
        return data
    }
    public func store(_ key: SigningPrivateKey) throws {
        try add(key.key.seedRepresentation, fingerprint: key.publicKey.fingerprint, role: "signing")
    }
    public func store(_ key: EncryptionPrivateKey) throws {
        try add(key.key.seedRepresentation, fingerprint: key.publicKey.fingerprint, role: "encryption")
    }
    public func loadSigningKey(expected: SigningPublicKey) throws -> SigningPrivateKey {
        let seed = try load(expected.fingerprint, role: "signing")
        do { return SigningPrivateKey(try MLDSA65.PrivateKey(seedRepresentation: seed, publicKey: expected.key)) }
        catch { throw QuantumShieldError.invalidKey }
    }
    public func loadEncryptionKey(expected: EncryptionPublicKey) throws -> EncryptionPrivateKey {
        let seed = try load(expected.fingerprint, role: "encryption")
        do { return EncryptionPrivateKey(try XWingMLKEM768X25519.PrivateKey(seedRepresentation: seed, publicKey: expected.key)) }
        catch { throw QuantumShieldError.invalidKey }
    }
    public func deleteSigningKey(_ publicKey: SigningPublicKey) throws { try delete(publicKey.fingerprint, role: "signing") }
    public func deleteEncryptionKey(_ publicKey: EncryptionPublicKey) throws { try delete(publicKey.fingerprint, role: "encryption") }
    private func delete(_ fingerprint: Data, role: String) throws {
        let status = SecItemDelete(query(fingerprint, role: role) as CFDictionary)
        guard status == errSecSuccess else { throw QuantumShieldError.storageFailure(status) }
    }
}
#endif
