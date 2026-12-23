import CryptoVault
import Flutter
import Foundation

/// HPKE with the X25519 suite, through `CryptoVaultHPKE` of the Swift library.
/// The library needs iOS 17. Below it `isSupported` is `false` and every other
/// call fails with `ALGORITHM_NOT_SUPPORTED`. X-Wing does not exist in the Swift
/// library, so it fails the same way with no library call.
///
/// The adapter passes `info` as given and sends an empty `aad`, so payloads open
/// on Android and on any RFC 9180 library with an empty `aad`.
final class HpkeHostApiImpl: HpkeHostApi {
  func isSupported(suite: HpkeSuiteMessage) throws -> Bool {
    guard suite == .x25519 else { return false }
    if #available(iOS 17.0, *) { return true }
    return false
  }

  func generateKey(suite: HpkeSuiteMessage) throws -> HpkeKeyMessage {
    try requireSupported(suite)
    guard #available(iOS 17.0, *) else { throw unsupported() }
    let pair = CryptoVaultHPKE().generateKeyPair()
    return HpkeKeyMessage(
      suite: suite, publicKey: FlutterStandardTypedData(bytes: pair.publicKey),
      privateKey: FlutterStandardTypedData(bytes: pair.privateKey))
  }

  func encrypt(
    recipientPublicKey: FlutterStandardTypedData, plainText: FlutterStandardTypedData,
    info: FlutterStandardTypedData, suite: HpkeSuiteMessage
  ) throws -> FlutterStandardTypedData {
    try requireSupported(suite)
    guard #available(iOS 17.0, *) else { throw unsupported() }
    do {
      let sealed = try CryptoVaultHPKE.seal(
        plainText.data, to: recipientPublicKey.data, info: info.data, aad: Data())
      return FlutterStandardTypedData(bytes: sealed)
    } catch {
      throw pigeonError(error, subject: "HPKE")
    }
  }

  func decrypt(
    key: HpkeKeyMessage, encrypted: FlutterStandardTypedData, info: FlutterStandardTypedData
  ) throws -> FlutterStandardTypedData {
    try requireSupported(key.suite)
    guard #available(iOS 17.0, *) else { throw unsupported() }
    // A missing private key reaches the library as empty bytes, which it rejects.
    do {
      return FlutterStandardTypedData(
        bytes: try CryptoVaultHPKE().open(
          encrypted.data, privateKey: key.privateKey?.data ?? Data(), info: info.data, aad: Data()))
    } catch {
      throw pigeonError(error, subject: "HPKE")
    }
  }

  // The library keeps no state between calls, so there is nothing to release.
  func releaseKey(key: HpkeKeyMessage) throws {}

  private func requireSupported(_ suite: HpkeSuiteMessage) throws {
    if suite != .x25519 { throw unsupported() }
  }

  private func unsupported() -> CryptoVaultPigeonError {
    pigeonFail(
      "ALGORITHM_NOT_SUPPORTED",
      "HPKE on iOS needs iOS 17 and supports the X25519 suite only")
  }
}
