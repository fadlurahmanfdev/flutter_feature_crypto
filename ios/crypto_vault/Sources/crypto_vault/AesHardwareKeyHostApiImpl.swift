import CryptoKit
import CryptoVault
import Flutter
import Foundation

/// AES-256-GCM with a key that a Secure Enclave P-256 key protects. The enclave
/// is required, so a device without one fails with `ALGORITHM_NOT_SUPPORTED`.
///
/// The Secure Enclave holds P-256 keys only, so the AES key cannot live in it.
/// The Swift library ships the parts and leaves the order to the caller, and
/// this file is that caller. The steps live here and nowhere else:
///
/// 1. `CryptoVaultAES.generateKey()` makes the AES key.
/// 2. `CryptoVaultSecureEnclaveKeyStore.save` makes the enclave key, locks the
///    AES key with it and keeps only the wrapped bytes.
/// 3. Every `encrypt` and `decrypt` loads them, `CryptoVaultP256.decrypt`
///    opens them inside the enclave, `CryptoVaultAES` uses the key, and the key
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
      // Swift makes the enclave key on the first save, wraps the AES key with
      // it and keeps the wrapped bytes. An alias that holds a key throws
      // `keyAlreadyExists`, and no software key is allowed.
      let keyStore = try CryptoVaultSecureEnclaveKeyStore(
        configuration: CryptoVaultSecureEnclaveKeyStoreConfiguration(
          service: alias,
          requireHardware: true,  // always: this class has no software fallback
          userAuthentication: Self.userAuthentication(ios.userAuthentication),
          accessibility: Self.accessibility(ios.dataAccessibility)))
      let key = CryptoVaultAES.generateKey()
      try keyStore.save(key.withUnsafeBytes { Data($0) }, account: alias)
    } catch {
      throw pigeonError(error, subject: "AES")
    }
  }

  func encrypt(
    alias: String, plainText: FlutterStandardTypedData, aad: FlutterStandardTypedData
  ) throws -> FlutterStandardTypedData {
    try checkAlias(alias)
    do {
      let key = try unwrapKey(alias)
      let sealed = try CryptoVaultAES.encrypt(plainText.data, using: key, authenticating: aad.data)
      return FlutterStandardTypedData(bytes: sealed)
    } catch {
      throw pigeonError(error, subject: "AES")
    }
  }

  func decrypt(
    alias: String, payload: FlutterStandardTypedData, aad: FlutterStandardTypedData
  ) throws -> FlutterStandardTypedData {
    try checkAlias(alias)
    do {
      let key = try unwrapKey(alias)
      let plain = try CryptoVaultAES.decrypt(payload.data, using: key, authenticating: aad.data)
      return FlutterStandardTypedData(bytes: plain)
    } catch {
      throw pigeonError(error, subject: "AES")
    }
  }

  func isKeyExist(alias: String) throws -> Bool {
    try checkAlias(alias)
    do {
      return try makeStore(alias).load(account: alias) != nil
    } catch {
      throw pigeonError(error, subject: "AES")
    }
  }

  func deleteKey(alias: String) throws {
    try checkAlias(alias)
    do {
      try makeStore(alias).delete(account: alias)
      try makeWrappingKey(alias).deleteKey()
    } catch {
      throw pigeonError(error, subject: "AES")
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
      throw pigeonFail("KEY_NOT_FOUND", "Nothing is stored under alias \"\(alias)\"")
    }
    do {
      return SymmetricKey(data: try makeWrappingKey(alias).decrypt(wrapped))
    } catch CryptoVaultError.keyUnavailable {
      throw pigeonFail(
        "KEY_PERMANENTLY_INVALIDATED",
        "The wrapping key of alias \"\(alias)\" is gone or cannot open the saved key. Generate the key again.")
    }
  }

  /// Only `generateKey` reads `requireHardware` and `userAuthentication` of the
  /// configuration. Every other call passes values that the library ignores.
  private func makeWrappingKey(_ alias: String) throws -> CryptoVaultP256 {
    try CryptoVaultP256(
      configuration: CryptoVaultP256Configuration(
        service: alias, requireHardware: false, userAuthentication: .none))
  }

  /// `accessibility` is read when an item is saved. Reads and deletes ignore it.
  private func makeStore(
    _ alias: String, accessibility: CryptoVaultDataAccessibility = .whenUnlockedThisDeviceOnly
  ) throws -> CryptoVaultKeychainDataStore {
    try CryptoVaultKeychainDataStore(service: alias, accessibility: accessibility)
  }

  private static func userAuthentication(_ message: IosUserAuthenticationMessage)
    -> CryptoVaultUserAuthentication
  {
    switch message {
    case .none: return .none
    case .userPresence: return .userPresence
    case .biometryCurrentSet: return .biometryCurrentSet
    }
  }

  private static func accessibility(_ message: IosDataAccessibilityMessage) -> CryptoVaultDataAccessibility {
    switch message {
    case .whenUnlockedThisDeviceOnly: return .whenUnlockedThisDeviceOnly
    case .afterFirstUnlockThisDeviceOnly: return .afterFirstUnlockThisDeviceOnly
    }
  }
}
