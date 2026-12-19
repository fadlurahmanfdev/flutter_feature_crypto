import Flutter
import CryptoKit
import CryptoVault
import Foundation
import LocalAuthentication
import Security

/// AES-256-GCM with a key that is wrapped by a Secure Enclave P-256 key.
///
/// - The AES key is made once, wrapped with the public half of an enclave key
///   (ECIES) and only the wrapped bytes are kept in the Keychain. The enclave
///   key cannot be exported.
/// - Every call unwraps the key inside the enclave, uses it and drops it. The
///   key is plain data in memory only during that call.
/// - Payload: `| version (1) | nonce (12) | cipher text | tag (16) |`, the same
///   as on Android. The nonce is made by CryptoKit.
final class AesKeyStoreHostApiImpl: AesKeyStoreHostApi {
  private static let service = "crypto_vault.aes"
  private static let enclaveTagPrefix = "crypto_vault.aes.wrap."
  private static let wrapAlgorithm = SecKeyAlgorithm.eciesEncryptionCofactorVariableIVX963SHA256AESGCM

  private static let version: UInt8 = 1
  private static let nonceLength = 12
  private static let tagLength = 16
  private static let overhead = 1 + nonceLength + tagLength
  private static let maxPlainTextLength = 16 * 1024 * 1024

  /// Keeps one authenticated context per alias so a validity window can be honoured.
  private var contexts: [String: LAContext] = [:]
  private let lock = NSLock()

  // MARK: - AesKeyStoreHostApi

  func generateKey(alias: String, options: AesKeyOptionsMessage) throws {
    try checkAlias(alias)
    guard SecureEnclave.isAvailable else {
      throw fail(
        "ALGORITHM_NOT_SUPPORTED",
        "The Secure Enclave is not available on this device or in the Simulator")
    }
    if try loadEntry(alias) != nil {
      throw fail(
        "KEY_ALREADY_EXISTS",
        "A key already exists for alias \"\(alias)\". Delete it first to replace it.")
    }
    // A leftover enclave key without a wrapped key is not usable. Start clean.
    deleteEnclaveKey(alias)

    let validity = options.userAuthenticationValiditySeconds
    if let validity, validity <= 0 {
      throw fail("INVALID_ARGUMENT", "userAuthenticationValiditySeconds must be positive")
    }
    let enclaveKey = try makeEnclaveKey(
      alias, authenticated: validity != nil,
      biometryCurrentSet: options.ios.invalidateOnBiometryChange)

    do {
      guard let publicKey = SecKeyCopyPublicKey(enclaveKey) else {
        throw fail("UNKNOWN", "Could not read the public key of the enclave key")
      }
      var aesKey = AESGCMCipher.generateKey().withUnsafeBytes { Data($0) }
      defer { aesKey.resetBytes(in: 0..<aesKey.count) }

      var error: Unmanaged<CFError>?
      guard
        let wrapped = SecKeyCreateEncryptedData(
          publicKey, Self.wrapAlgorithm, aesKey as CFData, &error) as Data?
      else {
        throw map(error?.takeRetainedValue(), "wrap the AES key")
      }
      try storeEntry(alias, wrapped: wrapped, validity: validity)
    } catch {
      deleteEnclaveKey(alias)
      throw error
    }
  }

  func encrypt(
    alias: String, plainText: FlutterStandardTypedData, aad: FlutterStandardTypedData
  ) throws -> FlutterStandardTypedData {
    try checkAlias(alias)
    try checkAad(aad.data)
    guard plainText.data.count <= Self.maxPlainTextLength else {
      throw fail(
        "INVALID_ARGUMENT",
        "Plain text is \(plainText.data.count) bytes, but one message can hold at most "
          + "\(Self.maxPlainTextLength). Split the data into chunks.")
    }
    guard let entry = try loadEntry(alias) else { throw keyNotFound(alias) }
    let key = try unwrap(alias, entry)
    do {
      let box = try AES.GCM.seal(plainText.data, using: key, authenticating: aad.data)
      guard let combined = box.combined else {
        throw fail("UNKNOWN", "The cipher made an unexpected nonce length")
      }
      return FlutterStandardTypedData(bytes: Data([Self.version]) + combined)
    } catch let error as CryptoVaultPigeonError {
      throw error
    } catch {
      throw fail("UNKNOWN", "Failed to encrypt with AES: \(error)")
    }
  }

  func decrypt(
    alias: String, payload: FlutterStandardTypedData, aad: FlutterStandardTypedData
  ) throws -> FlutterStandardTypedData {
    try checkAlias(alias)
    try checkAad(aad.data)
    guard let entry = try loadEntry(alias) else { throw keyNotFound(alias) }
    let data = Data(payload.data)  // re-based, so indices start at 0
    guard data.count >= Self.overhead, data[0] == Self.version else { throw openFailed() }
    let key = try unwrap(alias, entry)
    do {
      let box = try AES.GCM.SealedBox(combined: data.dropFirst())
      let plain = try AES.GCM.open(box, using: key, authenticating: aad.data)
      return FlutterStandardTypedData(bytes: plain)
    } catch {
      throw openFailed()
    }
  }

  func isKeyExist(alias: String) throws -> Bool {
    try checkAlias(alias)
    return try loadEntry(alias) != nil
  }

  func deleteKey(alias: String) throws {
    try checkAlias(alias)
    let status = SecItemDelete(entryQuery(alias) as CFDictionary)
    guard status == errSecSuccess || status == errSecItemNotFound else {
      throw fail("UNKNOWN", "Failed to delete the wrapped key (OSStatus \(status))")
    }
    deleteEnclaveKey(alias)
    lock.lock()
    contexts[alias] = nil
    lock.unlock()
  }

  // MARK: - Secure Enclave key

  private func enclaveTag(_ alias: String) -> Data { Data((Self.enclaveTagPrefix + alias).utf8) }

  private func makeEnclaveKey(_ alias: String, authenticated: Bool, biometryCurrentSet: Bool)
    throws -> SecKey
  {
    var flags: SecAccessControlCreateFlags = [.privateKeyUsage]
    if authenticated { flags.insert(biometryCurrentSet ? .biometryCurrentSet : .userPresence) }
    var error: Unmanaged<CFError>?
    guard
      let access = SecAccessControlCreateWithFlags(
        nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, flags, &error)
    else {
      throw map(error?.takeRetainedValue(), "create the access control")
    }
    let attributes: [String: Any] = [
      kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
      kSecAttrKeySizeInBits as String: 256,
      kSecAttrTokenID as String: kSecAttrTokenIDSecureEnclave,
      kSecPrivateKeyAttrs as String: [
        kSecAttrIsPermanent as String: true,
        kSecAttrApplicationTag as String: enclaveTag(alias),
        kSecAttrAccessControl as String: access,
      ] as [String: Any],
    ]
    guard let key = SecKeyCreateRandomKey(attributes as CFDictionary, &error) else {
      throw map(error?.takeRetainedValue(), "create the enclave key")
    }
    return key
  }

  private func loadEnclaveKey(_ alias: String, validity: Int64?) throws -> SecKey {
    var query: [String: Any] = [
      kSecClass as String: kSecClassKey,
      kSecAttrApplicationTag as String: enclaveTag(alias),
      kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
      kSecReturnRef as String: true,
    ]
    if let validity { query[kSecUseAuthenticationContext as String] = context(alias, validity) }
    var item: CFTypeRef?
    let status = SecItemCopyMatching(query as CFDictionary, &item)
    guard status == errSecSuccess, let item else {
      // The wrapped key exists but its enclave key is gone, for example after
      // a biometry change with `.biometryCurrentSet`.
      throw fail(
        "KEY_PERMANENTLY_INVALIDATED",
        "The enclave key of alias \"\(alias)\" is gone. Generate the key again.")
    }
    return item as! SecKey  // swiftlint:disable:this force_cast
  }

  private func deleteEnclaveKey(_ alias: String) {
    SecItemDelete(
      [
        kSecClass as String: kSecClassKey,
        kSecAttrApplicationTag as String: enclaveTag(alias),
      ] as CFDictionary)
  }

  /// One context per alias, so the user is not asked again inside the window.
  private func context(_ alias: String, _ validity: Int64) -> LAContext {
    lock.lock()
    defer { lock.unlock() }
    if let existing = contexts[alias] { return existing }
    let context = LAContext()
    context.touchIDAuthenticationAllowableReuseDuration = min(
      TimeInterval(validity), LATouchIDAuthenticationMaximumAllowableReuseDuration)
    contexts[alias] = context
    return context
  }

  // MARK: - Keychain entry (the wrapped AES key)

  private struct Entry {
    let wrapped: Data
    let validity: Int64?
  }

  private func entryQuery(_ alias: String) -> [String: Any] {
    [
      kSecClass as String: kSecClassGenericPassword,
      kSecAttrService as String: Self.service,
      kSecAttrAccount as String: alias,
      kSecAttrSynchronizable as String: false,
    ]
  }

  private func storeEntry(_ alias: String, wrapped: Data, validity: Int64?) throws {
    var query = entryQuery(alias)
    query[kSecValueData as String] = wrapped
    query[kSecAttrGeneric as String] = Data(String(validity ?? 0).utf8)
    query[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
    let status = SecItemAdd(query as CFDictionary, nil)
    if status == errSecDuplicateItem {
      throw fail("KEY_ALREADY_EXISTS", "A key already exists for alias \"\(alias)\"")
    }
    guard status == errSecSuccess else {
      throw fail("UNKNOWN", "Failed to store the wrapped key (OSStatus \(status))")
    }
  }

  private func loadEntry(_ alias: String) throws -> Entry? {
    var query = entryQuery(alias)
    query[kSecReturnData as String] = true
    query[kSecReturnAttributes as String] = true
    query[kSecMatchLimit as String] = kSecMatchLimitOne
    var item: CFTypeRef?
    let status = SecItemCopyMatching(query as CFDictionary, &item)
    if status == errSecItemNotFound { return nil }
    guard status == errSecSuccess, let found = item as? [String: Any],
      let wrapped = found[kSecValueData as String] as? Data
    else {
      throw fail("UNKNOWN", "Failed to read the wrapped key (OSStatus \(status))")
    }
    let seconds = (found[kSecAttrGeneric as String] as? Data)
      .flatMap { String(data: $0, encoding: .utf8) }
      .flatMap { Int64($0) }
    return Entry(wrapped: wrapped, validity: (seconds ?? 0) > 0 ? seconds : nil)
  }

  private func unwrap(_ alias: String, _ entry: Entry) throws -> SymmetricKey {
    let enclaveKey = try loadEnclaveKey(alias, validity: entry.validity)
    var error: Unmanaged<CFError>?
    guard
      var raw = SecKeyCreateDecryptedData(
        enclaveKey, Self.wrapAlgorithm, entry.wrapped as CFData, &error) as Data?
    else {
      throw map(error?.takeRetainedValue(), "unwrap the AES key")
    }
    defer { raw.resetBytes(in: 0..<raw.count) }
    guard raw.count == 32 else {
      throw fail("INVALID_KEY", "The wrapped key is not 32 bytes")
    }
    return SymmetricKey(data: raw)
  }

  // MARK: - Errors

  private func checkAlias(_ alias: String) throws {
    if alias.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
      throw fail("INVALID_KEY_ALIAS", "The key store alias is blank")
    }
  }

  private func checkAad(_ aad: Data) throws {
    if aad.isEmpty { throw fail("INVALID_ARGUMENT", "aad is required and must not be empty") }
  }

  private func keyNotFound(_ alias: String) -> CryptoVaultPigeonError {
    fail("KEY_NOT_FOUND", "Nothing is stored under alias \"\(alias)\"")
  }

  /// One message for every open failure, so the caller cannot tell which check failed.
  private func openFailed() -> CryptoVaultPigeonError {
    fail("INTEGRITY_CHECK_FAILED", "Failed to decrypt with AES")
  }

  private func fail(_ code: String, _ message: String) -> CryptoVaultPigeonError {
    CryptoVaultPigeonError(code: code, message: message, details: nil)
  }

  private func map(_ error: CFError?, _ action: String) -> CryptoVaultPigeonError {
    let code = error.map { CFErrorGetCode($0) } ?? 0
    switch Int32(truncatingIfNeeded: code) {
    case errSecUserCanceled, errSecAuthFailed, Int32(LAError.userCancel.rawValue),
      Int32(LAError.authenticationFailed.rawValue):
      return fail("USER_NOT_AUTHENTICATED", "The user did not authenticate")
    default:
      return fail("UNKNOWN", "Failed to \(action): \(error.map { String(describing: $0) } ?? "unknown")")
    }
  }
}
