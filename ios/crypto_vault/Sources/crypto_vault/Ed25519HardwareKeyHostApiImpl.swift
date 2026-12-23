import CryptoVault
import Flutter
import Foundation

/// The identifier is the tag of the P-256 key in the Secure Enclave and the
/// Keychain account of the encrypted Ed25519 private key. On Android it is the
/// Keystore alias. A device without a Secure Enclave fails with
/// `ALGORITHM_NOT_SUPPORTED`.
final class Ed25519HardwareKeyHostApiImpl: Ed25519HardwareKeyHostApi {

  /// 1. `CryptoVaultECIES.generateSecureEnclaveKey` makes a P-256 key in the Secure Enclave.
  /// 2. `CryptoVaultEd25519.generateKeyPair` makes the Ed25519 key in software.
  /// 3. `CryptoVaultECIES.encrypt` encrypts the private key with the P-256 key.
  /// 4. `CryptoVaultKeychainManager.save` keeps the encrypted bytes.
  ///
  /// Returns the public key.
  func generateKey(identifier: String, iosService: String?, options: Ed25519KeyOptionsMessage) throws
    -> FlutterStandardTypedData
  {
    try checkAlias(identifier)
    do {
      let ecies = CryptoVaultECIES()
      _ = try ecies.generateSecureEnclaveKey(tag: identifier)
      let keyPair = CryptoVaultEd25519().generateKeyPair()
      let encrypted = try ecies.encrypt(keyPair.privateKey, tag: identifier)
      try keychainManager(iosService).save(encrypted, account: identifier)
      return FlutterStandardTypedData(bytes: keyPair.publicKey)
    } catch {
      throw pigeonError(error, subject: "Ed25519")
    }
  }

  /// 1. `CryptoVaultKeychainManager.load` reads the encrypted private key.
  /// 2. `CryptoVaultECIES.decrypt` opens it with the P-256 key in the enclave.
  /// 3. `CryptoVaultEd25519.sign` signs the data with the private key.
  func sign(identifier: String, iosService: String?, data: FlutterStandardTypedData) throws -> FlutterStandardTypedData {
    try checkAlias(identifier)
    do {
      guard let encrypted = try keychainManager(iosService).load(account: identifier) else {
        throw pigeonFail("KEY_NOT_FOUND", "No key is stored under identifier \"\(identifier)\"")
      }
      let privateKey = try openStoredKey(encrypted, tag: identifier)
      return FlutterStandardTypedData(
        bytes: try CryptoVaultEd25519().sign(data.data, privateKey: privateKey))
    } catch {
      throw pigeonError(error, subject: "Ed25519")
    }
  }
}
