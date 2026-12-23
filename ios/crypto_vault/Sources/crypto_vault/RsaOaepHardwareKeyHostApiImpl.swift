import CryptoVault
import Flutter
import Foundation

/// The identifier is the tag of the P-256 key in the Secure Enclave and the
/// Keychain account of the encrypted RSA private key. A device without a Secure
/// Enclave fails with `ALGORITHM_NOT_SUPPORTED`.
final class RsaOaepHardwareKeyHostApiImpl: RsaOaepHardwareKeyHostApi {

  /// 1. `CryptoVaultECIES.generateSecureEnclaveKey` makes a P-256 key.
  /// 2. `CryptoVaultRSAOaep.generateKeyPair` makes the RSA key in software.
  /// 3. `CryptoVaultECIES.encrypt` encrypts the private key with the P-256 key.
  /// 4. `CryptoVaultKeychainDataStore.save` keeps the encrypted bytes.
  ///
  /// Returns the public key, PKCS#1 DER.
  func generateKey(identifier: String, options: RsaKeyOptionsMessage) throws
    -> FlutterStandardTypedData
  {
    try checkAlias(identifier)
    do {
      let ecies = CryptoVaultECIES()
      _ = try ecies.generateSecureEnclaveKey(tag: identifier)
      let keyPair = try CryptoVaultRSAOaep().generateKeyPair()
      let encrypted = try ecies.encrypt(keyPair.privateKey, tag: identifier)
      try CryptoVaultKeychainDataStore().save(encrypted, account: identifier)
      return FlutterStandardTypedData(bytes: keyPair.publicKey)
    } catch {
      throw pigeonError(error, subject: "RSA-OAEP")
    }
  }

  func getPublicKey(identifier: String) throws -> FlutterStandardTypedData {
    try checkAlias(identifier)
    do {
      return FlutterStandardTypedData(
        bytes: try CryptoVaultRSAOaep().publicKey(privateKey: try loadKey(identifier)))
    } catch {
      throw pigeonError(error, subject: "RSA-OAEP")
    }
  }

  func decrypt(identifier: String, encrypted: FlutterStandardTypedData) throws
    -> FlutterStandardTypedData
  {
    try checkAlias(identifier)
    do {
      return FlutterStandardTypedData(
        bytes: try CryptoVaultRSAOaep().decrypt(encrypted.data, privateKey: try loadKey(identifier)))
    } catch {
      throw pigeonError(error, subject: "RSA-OAEP")
    }
  }

  private func loadKey(_ identifier: String) throws -> Data {
    guard let encrypted = try CryptoVaultKeychainDataStore().load(account: identifier) else {
      throw pigeonFail("KEY_NOT_FOUND", "No key is stored under identifier \"\(identifier)\"")
    }
    return try CryptoVaultECIES().decrypt(encrypted, tag: identifier)
  }
}
