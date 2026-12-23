import CryptoVault
import Flutter
import Foundation

/// The identifier is the tag of the P-256 key in the Secure Enclave and the
/// Keychain account of the encrypted RSA private key. A device without a Secure
/// Enclave fails with `ALGORITHM_NOT_SUPPORTED`.
final class RsaPssHardwareKeyHostApiImpl: RsaPssHardwareKeyHostApi {

  /// 1. `CryptoVaultECIES.generateSecureEnclaveKey` makes a P-256 key.
  /// 2. `CryptoVaultRSAPSS.generateKeyPair` makes the RSA key in software.
  /// 3. `CryptoVaultECIES.encrypt` encrypts the private key with the P-256 key.
  /// 4. `CryptoVaultKeychainManager.save` keeps the encrypted bytes.
  ///
  /// Returns the public key, PKCS#1 DER.
  func generateKey(identifier: String, iosService: String?, options: RsaKeyOptionsMessage) throws
    -> FlutterStandardTypedData
  {
    try checkAlias(identifier)
    do {
      let ecies = CryptoVaultECIES()
      _ = try ecies.generateSecureEnclaveKey(tag: identifier)
      let keyPair = try CryptoVaultRSAPSS().generateKeyPair()
      let encrypted = try ecies.encrypt(keyPair.privateKey, tag: identifier)
      try keychainManager(iosService).save(encrypted, account: identifier)
      return FlutterStandardTypedData(bytes: keyPair.publicKey)
    } catch {
      throw pigeonError(error, subject: "RSA-PSS")
    }
  }

  func getPublicKey(identifier: String, iosService: String?) throws -> FlutterStandardTypedData {
    try checkAlias(identifier)
    do {
      return FlutterStandardTypedData(
        bytes: try CryptoVaultRSAPSS().publicKey(privateKey: try loadKey(identifier, iosService: iosService)))
    } catch {
      throw pigeonError(error, subject: "RSA-PSS")
    }
  }

  func sign(identifier: String, iosService: String?, data: FlutterStandardTypedData) throws -> FlutterStandardTypedData {
    try checkAlias(identifier)
    do {
      return FlutterStandardTypedData(
        bytes: try CryptoVaultRSAPSS().sign(data.data, privateKey: try loadKey(identifier, iosService: iosService)))
    } catch {
      throw pigeonError(error, subject: "RSA-PSS")
    }
  }

  private func loadKey(_ identifier: String, iosService: String?) throws -> Data {
    guard let encrypted = try keychainManager(iosService).load(account: identifier) else {
      throw pigeonFail("KEY_NOT_FOUND", "No key is stored under identifier \"\(identifier)\"")
    }
    return try openStoredKey(encrypted, tag: identifier)
  }
}
