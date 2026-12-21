import CryptoVault
import Flutter
import Foundation

/// HPKE with the X25519 suite, through `HPKECipher` and `HPKEKeyPair` of the Swift
/// library. The library needs iOS 17. Below it `isSupported` is `false` and every
/// other call fails with `ALGORITHM_NOT_SUPPORTED`. X-Wing does not exist in the
/// Swift library, so it fails the same way with no library call.
///
/// `HPKEKeyPair` keeps its private key inside the object, has no stored form and
/// opens once. Dart can only hold something it can send back, so this adapter
/// keeps the live pairs by id between `generateKey` and `decrypt` (D22 in
/// `doc/grand_design.md`). `decrypt` takes the pair out of the registry before it
/// opens, so a pair opens once. `releaseKey` drops a pair that is not used.
///
/// The adapter passes `info` as given and leaves `aad` at the library default
/// (empty), so payloads open on Android and on any RFC 9180 library with an empty
/// `aad`.
final class HpkeHostApiImpl: HpkeHostApi {
  // `HPKEKeyPair` is a class, so `AnyObject` holds it without an availability
  // mark on this type. The methods below cast it under `#available`.
  private var pairs: [String: AnyObject] = [:]
  private let lock = NSLock()

  func isSupported(suite: HpkeSuiteMessage) throws -> Bool {
    guard suite == .x25519 else { return false }
    if #available(iOS 17.0, *) { return true }
    return false
  }

  func generateKey(suite: HpkeSuiteMessage) throws -> HpkeKeyMessage {
    try requireSupported(suite)
    guard #available(iOS 17.0, *) else { throw unsupported() }
    let pair = HPKEKeyPair()
    let handle = UUID().uuidString
    lock.lock()
    pairs[handle] = pair
    lock.unlock()
    return HpkeKeyMessage(
      suite: suite, publicKey: FlutterStandardTypedData(bytes: pair.publicKey), handle: handle)
  }

  func encrypt(
    recipientPublicKey: FlutterStandardTypedData, plainText: FlutterStandardTypedData,
    info: FlutterStandardTypedData, suite: HpkeSuiteMessage
  ) throws -> FlutterStandardTypedData {
    try requireSupported(suite)
    guard #available(iOS 17.0, *) else { throw unsupported() }
    do {
      let sealed = try HPKECipher.seal(
        plainText.data, to: recipientPublicKey.data, info: info.data)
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
    // Only the iOS field is read. The pair leaves the registry before it opens, so
    // a second call with the same handle finds nothing.
    guard let handle = key.handle, let pair = take(handle) as? HPKEKeyPair else {
      throw pigeonFail("KEY_NOT_FOUND", "No HPKE key pair is held for this handle")
    }
    do {
      return FlutterStandardTypedData(bytes: try pair.open(encrypted.data, info: info.data))
    } catch {
      throw pigeonError(error, subject: "HPKE")
    }
  }

  func releaseKey(key: HpkeKeyMessage) throws {
    if let handle = key.handle { _ = take(handle) }
  }

  private func take(_ handle: String) -> AnyObject? {
    lock.lock()
    defer { lock.unlock() }
    return pairs.removeValue(forKey: handle)
  }

  private func requireSupported(_ suite: HpkeSuiteMessage) throws {
    if suite != .x25519 { throw unsupported() }
  }

  private func unsupported() -> CryptoVaultPigeonError {
    pigeonFail(
      "ALGORITHM_NOT_SUPPORTED",
      "HPKE on iOS needs iOS 17 and supports the X25519 suite only")
  }
}
