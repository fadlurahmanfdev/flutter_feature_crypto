import CryptoKit
import CryptoVault
import Flutter
import Foundation

/// The identifier is the tag of the P-256 key in the Secure Enclave and the
/// Keychain account of the encrypted AES key. On Android it is the Keystore
/// alias. A device without a Secure Enclave fails with `ALGORITHM_NOT_SUPPORTED`.
final class AesHardwareKeyHostApiImpl: AesHardwareKeyHostApi {

  /// 1. `CryptoVaultECIES.generateKey` makes a P-256 key in the Secure Enclave.
  /// 2. `CryptoVaultAES.generateKey` makes the AES key in software.
  /// 3. `CryptoVaultECIES.encrypt` encrypts the AES key with the P-256 key.
  /// 4. `CryptoVaultKeychainDataStoreV2.save` keeps the encrypted bytes.
  func generateKey(identifier: String, options: AesKeyOptionsMessage) throws {
    try checkAlias(identifier)
    do {
      let ecies = CryptoVaultECIES()
      _ = try ecies.generateKey(tag: identifier)
      let key = CryptoVaultAES.generateKey()
      let encrypted = try ecies.encrypt(key.withUnsafeBytes { Data($0) }, tag: identifier)
      try CryptoVaultKeychainDataStoreV2().save(encrypted, account: identifier)
    } catch {
      throw pigeonError(error, subject: "AES")
    }
  }

  /// 1. `CryptoVaultKeychainDataStoreV2.load` reads the encrypted AES key.
  /// 2. `CryptoVaultECIES.decrypt` opens it with the P-256 key in the enclave.
  /// 3. `CryptoVaultAES.encrypt` encrypts the plain text with the AES key.
  func encrypt(identifier: String, plainText: FlutterStandardTypedData) throws
    -> FlutterStandardTypedData
  {
    try checkAlias(identifier)
    do {
      guard let encrypted = try CryptoVaultKeychainDataStoreV2().load(account: identifier) else {
        throw pigeonFail("KEY_NOT_FOUND", "No key is stored under identifier \"\(identifier)\"")
      }
      let key = SymmetricKey(data: try CryptoVaultECIES().decrypt(encrypted, tag: identifier))
      return FlutterStandardTypedData(bytes: try CryptoVaultAES.encrypt(plainText.data, using: key))
    } catch {
      throw pigeonError(error, subject: "AES")
    }
  }
}
