import CryptoKit
import CryptoVault
import Flutter
import Foundation

/// The identifier is the tag of the P-256 key in the Secure Enclave and the
/// Keychain account of the encrypted AES key. On Android it is the Keystore
/// alias. A device without a Secure Enclave fails with `ALGORITHM_NOT_SUPPORTED`.
final class AesHardwareKeyHostApiImpl: AesHardwareKeyHostApi {

  /// 1. `CryptoVaultECIES.generateSecureEnclaveKey` makes a P-256 key in the Secure Enclave.
  /// 2. `CryptoVaultAES.generateKey` makes the AES key in software.
  /// 3. `CryptoVaultECIES.encrypt` encrypts the AES key with the P-256 key.
  /// 4. `CryptoVaultKeychainManager.save` keeps the encrypted bytes.
  func generateKey(identifier: String, iosService: String?, options: AesKeyOptionsMessage) throws {
    try checkAlias(identifier)
    do {
      let ecies = CryptoVaultECIES()
      _ = try ecies.generateSecureEnclaveKey(tag: identifier)
      let key = CryptoVaultAES.generateKey()
      let encrypted = try ecies.encrypt(key.withUnsafeBytes { Data($0) }, tag: identifier)
      try keychainManager(iosService).save(encrypted, account: identifier)
    } catch {
      throw pigeonError(error, subject: "AES")
    }
  }

  /// Encrypts the plain text with the AES key. See `loadKey`.
  func encrypt(
    identifier: String, iosService: String?, plainText: FlutterStandardTypedData, aad: FlutterStandardTypedData
  ) throws
    -> FlutterStandardTypedData
  {
    try checkAlias(identifier)
    do {
      let key = try loadKey(identifier, iosService: iosService)
      return FlutterStandardTypedData(bytes: try CryptoVaultAES.encrypt(plainText.data, using: key, authenticating: aad.data))
    } catch {
      throw pigeonError(error, subject: "AES")
    }
  }

  /// Decrypts the payload with the AES key and returns the plain text. See `loadKey`.
  func decrypt(
    identifier: String, iosService: String?, payload: FlutterStandardTypedData, aad: FlutterStandardTypedData
  ) throws
    -> FlutterStandardTypedData
  {
    try checkAlias(identifier)
    do {
      let key = try loadKey(identifier, iosService: iosService)
      return FlutterStandardTypedData(bytes: try CryptoVaultAES.decrypt(payload.data, using: key, authenticating: aad.data))
    } catch {
      throw pigeonError(error, subject: "AES")
    }
  }

  /// 1. `CryptoVaultKeychainManager.load` reads the encrypted AES key.
  /// 2. `CryptoVaultECIES.decrypt` opens it with the P-256 key in the enclave.
  private func loadKey(_ identifier: String, iosService: String?) throws -> SymmetricKey {
    guard let encrypted = try keychainManager(iosService).load(account: identifier) else {
      throw pigeonFail("KEY_NOT_FOUND", "No key is stored under identifier \"\(identifier)\"")
    }
    return SymmetricKey(data: try openStoredKey(encrypted, tag: identifier))
  }
}
