import CryptoKit
import CryptoVault
import Flutter
import Foundation

/// AES-256-GCM with a key that a Secure Enclave P-256 key protects. The enclave
/// is required, so a device without one fails with `ALGORITHM_NOT_SUPPORTED`.
///
/// The Secure Enclave holds P-256 keys only, so the AES key cannot live in it.
/// The Swift library ships the parts and leaves the order to the caller, and
/// this file is that caller. The four steps live here and nowhere else:
///
/// 1. `AESGCMCipher.generateKey()` makes the AES key.
/// 2. `WrappingKey.wrap` locks it with the enclave key.
/// 3. `KeychainDataStore.save` keeps only the wrapped bytes.
/// 4. Every `encrypt` and `decrypt` loads them, `WrappingKey.unwrapSymmetricKey`
///    opens them inside the enclave, `AESGCMCipher` uses the key, and the key
///    is dropped. It is plain bytes in memory only during that call.
///
/// The alias names the wrapping key (its Keychain service) and the saved item
/// (service and account). The saved bytes are the wrapped key with no version,
/// key ID or header, and the sealed bytes go back to Dart unchanged. This file
/// calls no Security or CryptoKit primitive itself.
final class AesHardwareKeyHostApiImpl: AesHardwareKeyHostApi {

  // MARK: - AesHardwareKeyHostApi

  func generateKey(alias: String, options: AesKeyOptionsMessage) throws {
    try checkAlias(alias)
    let ios = options.ios
    do {
      let store = try makeStore(alias, accessibility: Self.accessibility(ios.dataAccessibility))
      guard try store.load(account: alias) == nil else { throw CryptoVaultError.keyAlreadyExists }

      let wrappingKey = try WrappingKey(
        configuration: WrappingKeyConfiguration(
          service: alias,
          requireHardware: true,  // always: this class has no software fallback
          userAuthentication: Self.userAuthentication(ios.userAuthentication)))
      _ = try wrappingKey.generateKey()
      do {
        let wrapped = try wrappingKey.wrap(AESGCMCipher.generateKey())
        try store.save(wrapped, account: alias)
      } catch {
        // No orphan wrapping key is left when the wrapped key could not be saved.
        try? wrappingKey.deleteKey()
        throw error
      }
    } catch {
      throw pigeonError(error)
    }
  }

  func encrypt(
    alias: String, plainText: FlutterStandardTypedData, aad: FlutterStandardTypedData
  ) throws -> FlutterStandardTypedData {
    try checkAlias(alias)
    do {
      let key = try unwrapKey(alias)
      let sealed = try AESGCMCipher.encrypt(plainText.data, using: key, authenticating: aad.data)
      return FlutterStandardTypedData(bytes: sealed)
    } catch {
      throw pigeonError(error)
    }
  }

  func decrypt(
    alias: String, payload: FlutterStandardTypedData, aad: FlutterStandardTypedData
  ) throws -> FlutterStandardTypedData {
    try checkAlias(alias)
    do {
      let key = try unwrapKey(alias)
      let plain = try AESGCMCipher.decrypt(payload.data, using: key, authenticating: aad.data)
      return FlutterStandardTypedData(bytes: plain)
    } catch {
      throw pigeonError(error)
    }
  }

  func isKeyExist(alias: String) throws -> Bool {
    try checkAlias(alias)
    do {
      return try makeStore(alias).load(account: alias) != nil
    } catch {
      throw pigeonError(error)
    }
  }

  func deleteKey(alias: String) throws {
    try checkAlias(alias)
    do {
      try makeStore(alias).delete(account: alias)
      try makeWrappingKey(alias).deleteKey()
    } catch {
      throw pigeonError(error)
    }
  }

  // MARK: - Library parts

  /// Loads the wrapped bytes and opens them with the enclave key.
  ///
  /// Nothing saved is `KEY_NOT_FOUND`. Bytes that are saved but that the
  /// wrapping key cannot open mean the key is lost, which is
  /// `KEY_PERMANENTLY_INVALIDATED`. The code comes from this state and never
  /// from a message.
  private func unwrapKey(_ alias: String) throws -> SymmetricKey {
    guard let wrapped = try makeStore(alias).load(account: alias) else {
      throw fail("KEY_NOT_FOUND", "Nothing is stored under alias \"\(alias)\"")
    }
    do {
      return try makeWrappingKey(alias).unwrapSymmetricKey(wrapped)
    } catch CryptoVaultError.keyUnavailable {
      throw fail(
        "KEY_PERMANENTLY_INVALIDATED",
        "The wrapping key of alias \"\(alias)\" is gone or cannot open the saved key. Generate the key again.")
    }
  }

  /// Only `generateKey` reads `requireHardware` and `userAuthentication` of the
  /// configuration. Every other call passes values that the library ignores.
  private func makeWrappingKey(_ alias: String) throws -> WrappingKey {
    try WrappingKey(
      configuration: WrappingKeyConfiguration(
        service: alias, requireHardware: false, userAuthentication: .none))
  }

  /// `accessibility` is read when an item is saved. Reads and deletes ignore it.
  private func makeStore(
    _ alias: String, accessibility: DataAccessibility = .whenUnlockedThisDeviceOnly
  ) throws -> KeychainDataStore {
    try KeychainDataStore(service: alias, accessibility: accessibility)
  }

  private static func userAuthentication(_ message: IosUserAuthenticationMessage)
    -> UserAuthentication
  {
    switch message {
    case .none: return .none
    case .userPresence: return .userPresence
    case .biometryCurrentSet: return .biometryCurrentSet
    }
  }

  private static func accessibility(_ message: IosDataAccessibilityMessage) -> DataAccessibility {
    switch message {
    case .whenUnlockedThisDeviceOnly: return .whenUnlockedThisDeviceOnly
    case .afterFirstUnlockThisDeviceOnly: return .afterFirstUnlockThisDeviceOnly
    }
  }

  // MARK: - Errors

  private func checkAlias(_ alias: String) throws {
    if alias.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
      throw fail("INVALID_KEY_ALIAS", "The key alias is blank")
    }
  }

  private func fail(_ code: String, _ message: String) -> CryptoVaultPigeonError {
    CryptoVaultPigeonError(code: code, message: message, details: nil)
  }

  /// Sends the library's error to Dart under the plugin code of the table in
  /// section 5 of `doc/grand_design.md`. Untrusted input failures carry no
  /// detail, as in the library.
  private func pigeonError(_ error: Error) -> CryptoVaultPigeonError {
    if let known = error as? CryptoVaultPigeonError { return known }
    guard let error = error as? CryptoVaultError else {
      return fail("UNKNOWN", "Unexpected failure: \(error)")
    }
    switch error {
    case .invalidKey:
      return fail("INVALID_KEY", "AES key must be 32 bytes")
    case .decryptionFailed:
      return fail("INTEGRITY_CHECK_FAILED", "Failed to decrypt with AES")
    case .invalidConfiguration:
      return fail("INVALID_ARGUMENT", "The alias is empty or longer than 128 bytes")
    case .messageTooLarge:
      return fail("INVALID_ARGUMENT", "The message is too large")
    case .keyAlreadyExists:
      return fail("KEY_ALREADY_EXISTS", "A key already exists for this alias. Delete it first to replace it.")
    case .keyUnavailable:
      return fail("KEY_NOT_FOUND", "No key is available for this alias")
    case .userAuthenticationFailed:
      return fail("USER_NOT_AUTHENTICATED", "The user did not authenticate")
    case .hardwareUnavailable:
      return fail("ALGORITHM_NOT_SUPPORTED", "The Secure Enclave is not available on this device or in the Simulator")
    default:
      return fail("UNKNOWN", "The AES key store failed: \(error)")
    }
  }
}
