import Flutter
import Foundation

/// X25519 by alias exists on Android only. The Swift library has X25519 for a
/// one-time key in memory, and no key that stays between launches, so every
/// method here refuses with `ALGORITHM_NOT_SUPPORTED`. `CryptoVaultX25519` still
/// works on iOS, because it runs in Dart. No library call is made.
final class X25519AndroidKeyStoreHostApiImpl: X25519AndroidKeyStoreHostApi {

  func generateKey(alias: String, options: AndroidX25519KeyOptionsMessage) throws
    -> FlutterStandardTypedData
  {
    throw unsupported()
  }

  func getPublicKey(alias: String) throws -> FlutterStandardTypedData {
    throw unsupported()
  }

  func deriveAesKey(
    alias: String, peerPublicKey: FlutterStandardTypedData, info: FlutterStandardTypedData,
    salt: FlutterStandardTypedData
  ) throws -> FlutterStandardTypedData {
    throw unsupported()
  }

  func isKeyExist(alias: String) throws -> Bool {
    throw unsupported()
  }

  func deleteKey(alias: String) throws {
    throw unsupported()
  }

  private func unsupported() -> CryptoVaultPigeonError {
    pigeonFail(
      "ALGORITHM_NOT_SUPPORTED",
      "X25519 keys kept by the platform exist on Android only. Use CryptoVaultX25519 on iOS.")
  }
}
