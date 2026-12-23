import Flutter
import Foundation

/// Not implemented on iOS yet. `CryptoVaultECDH` of the Swift library returns the
/// 65-byte public key form and has no way to delete a key, while the plugin uses
/// X.509 on both platforms (D25 in `doc/grand_design.md`).
final class P256HardwareKeyHostApiImpl: P256HardwareKeyHostApi {

  func generateKey(alias: String, options: P256KeyOptionsMessage) throws
    -> FlutterStandardTypedData
  {
    throw unimplemented()
  }

  func getPublicKey(alias: String) throws -> FlutterStandardTypedData {
    throw unimplemented()
  }

  func deriveAesKey(
    alias: String, peerPublicKey: FlutterStandardTypedData, info: FlutterStandardTypedData,
    salt: FlutterStandardTypedData
  ) throws -> FlutterStandardTypedData {
    throw unimplemented()
  }

  func isKeyExist(alias: String) throws -> Bool {
    throw unimplemented()
  }

  func deleteKey(alias: String) throws {
    throw unimplemented()
  }

  private func unimplemented() -> CryptoVaultPigeonError {
    pigeonFail("UNIMPLEMENTED", "P-256 hardware keys are not implemented on iOS yet")
  }
}
