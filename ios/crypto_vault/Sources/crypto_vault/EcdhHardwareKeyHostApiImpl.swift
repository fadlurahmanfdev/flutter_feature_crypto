import CryptoVault
import Flutter
import Foundation

/// The alias is the tag of a P-256 key in the Secure Enclave. A device without
/// one fails with `ALGORITHM_NOT_SUPPORTED`. Public keys are the 65-byte point,
/// which Dart writes as X.509.
final class EcdhHardwareKeyHostApiImpl: EcdhHardwareKeyHostApi {

  func generateKey(alias: String, options: EcdhKeyOptionsMessage) throws
    -> FlutterStandardTypedData
  {
    guard #available(iOS 14.0, *) else {
      throw pigeonFail("ALGORITHM_NOT_SUPPORTED", "P-256 key agreement on iOS needs iOS 14")
    }
    try checkAlias(alias)
    do {
      return FlutterStandardTypedData(
        bytes: try CryptoVaultECDH().generateSecureEnclaveKey(tag: alias))
    } catch {
      throw pigeonError(error, subject: "ECDH")
    }
  }

  /// The enclave keys of every scheme share one set of tags, so
  /// `CryptoVaultECIES.publicKey` reads this key too.
  func getPublicKey(alias: String) throws -> FlutterStandardTypedData {
    try checkAlias(alias)
    do {
      guard let publicKey = try CryptoVaultECIES().publicKey(tag: alias) else {
        throw pigeonFail("KEY_NOT_FOUND", "Nothing is stored under alias \"\(alias)\"")
      }
      return FlutterStandardTypedData(bytes: publicKey)
    } catch {
      throw pigeonError(error, subject: "ECDH")
    }
  }

  /// 1. `CryptoVaultECDH.sharedSecret` agrees inside the enclave.
  /// 2. `CryptoVaultECDH.deriveKey` derives the AES key.
  func deriveAesKey(
    alias: String, peerPublicKey: FlutterStandardTypedData, peerPoint: FlutterStandardTypedData,
    info: FlutterStandardTypedData, salt: FlutterStandardTypedData
  ) throws -> FlutterStandardTypedData {
    guard #available(iOS 14.0, *) else {
      throw pigeonFail("ALGORITHM_NOT_SUPPORTED", "P-256 key agreement on iOS needs iOS 14")
    }
    try checkAlias(alias)
    do {
      let secret = try CryptoVaultECDH().sharedSecret(tag: alias, peerPublicKey: peerPoint.data)
      let key = CryptoVaultECDH.deriveKey(sharedSecret: secret, salt: salt.data, info: info.data)
      return FlutterStandardTypedData(bytes: key.withUnsafeBytes { Data($0) })
    } catch {
      throw pigeonError(error, subject: "ECDH")
    }
  }

  func isKeyExist(alias: String) throws -> Bool {
    try checkAlias(alias)
    do {
      return try CryptoVaultSEKeyManager().containsKey(tag: alias)
    } catch {
      throw pigeonError(error, subject: "ECDH")
    }
  }
}
