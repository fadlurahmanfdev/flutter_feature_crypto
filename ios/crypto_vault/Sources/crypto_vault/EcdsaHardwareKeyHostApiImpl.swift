import CryptoVault
import Flutter
import Foundation

/// The identifier is the tag of a P-256 key in the Secure Enclave. A device
/// without one fails with `ALGORITHM_NOT_SUPPORTED`. Public keys are the 65-byte
/// point and signatures are DER, which Dart writes as X.509 and `r | s`.
final class EcdsaHardwareKeyHostApiImpl: EcdsaHardwareKeyHostApi {

  func generateKey(identifier: String, options: EcdsaKeyOptionsMessage) throws
    -> FlutterStandardTypedData
  {
    try checkAlias(identifier)
    do {
      return FlutterStandardTypedData(
        bytes: try CryptoVaultECDSA().generateSecureEnclaveKey(tag: identifier))
    } catch {
      throw pigeonError(error, subject: "ECDSA")
    }
  }

  func getPublicKey(identifier: String) throws -> FlutterStandardTypedData {
    try checkAlias(identifier)
    do {
      guard let publicKey = try CryptoVaultECDSA().publicKey(tag: identifier) else {
        throw pigeonFail("KEY_NOT_FOUND", "Nothing is stored under identifier \"\(identifier)\"")
      }
      return FlutterStandardTypedData(bytes: publicKey)
    } catch {
      throw pigeonError(error, subject: "ECDSA")
    }
  }

  /// Signs inside the enclave.
  func sign(identifier: String, data: FlutterStandardTypedData) throws -> FlutterStandardTypedData {
    try checkAlias(identifier)
    do {
      return FlutterStandardTypedData(
        bytes: try CryptoVaultECDSA().sign(data.data, tag: identifier))
    } catch {
      throw pigeonError(error, subject: "ECDSA")
    }
  }

  func isKeyExist(identifier: String) throws -> Bool {
    try checkAlias(identifier)
    do {
      return try CryptoVaultSEKeyManager().containsKey(tag: identifier)
    } catch {
      throw pigeonError(error, subject: "ECDSA")
    }
  }

  /// The Swift library cannot delete a Secure Enclave key.
  func deleteKey(identifier: String) throws {
    throw pigeonFail("UNIMPLEMENTED", "deleteKey is not implemented on iOS yet")
  }
}
