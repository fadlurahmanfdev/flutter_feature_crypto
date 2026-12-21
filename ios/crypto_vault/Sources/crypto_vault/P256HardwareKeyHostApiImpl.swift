import CryptoKit
import CryptoVault
import Flutter
import Foundation

/// P-256 key agreement with a key that lives in the Secure Enclave. The enclave
/// is required, so a device without one fails with `ALGORITHM_NOT_SUPPORTED`.
///
/// The Swift library does the whole flow in `P256AgreementKey`: it makes the key
/// in the enclave, keeps an opaque blob in the Keychain, agrees with the peer
/// key and derives the key with HKDF-SHA256. This file only maps types and
/// errors. The alias is the key's service name, so one alias holds one key. The
/// public key is always the X.509 form (91 bytes), the form of the Android
/// library. The derived key is copied into `Data` and goes back to Dart unchanged.
final class P256HardwareKeyHostApiImpl: P256HardwareKeyHostApi {

  // MARK: - P256HardwareKeyHostApi

  func generateKey(alias: String, options: P256KeyOptionsMessage) throws
    -> FlutterStandardTypedData
  {
    try checkAlias(alias)
    do {
      let info = try makeKey(alias).generateKey()
      return FlutterStandardTypedData(bytes: info.publicKey)
    } catch {
      throw pigeonError(error, subject: "P-256")
    }
  }

  func getPublicKey(alias: String) throws -> FlutterStandardTypedData {
    try checkAlias(alias)
    do {
      guard let info = try makeKey(alias).keyInfo() else { throw notFound(alias) }
      return FlutterStandardTypedData(bytes: info.publicKey)
    } catch {
      throw pigeonError(error, subject: "P-256")
    }
  }

  func deriveAesKey(
    alias: String, peerPublicKey: FlutterStandardTypedData, info: FlutterStandardTypedData,
    salt: FlutterStandardTypedData
  ) throws -> FlutterStandardTypedData {
    try checkAlias(alias)
    do {
      let key = try makeKey(alias).agree(with: peerPublicKey.data)
        .deriveKey(salt: salt.data, info: info.data)
      return FlutterStandardTypedData(bytes: key.withUnsafeBytes { Data($0) })
    } catch CryptoVaultError.keyUnavailable {
      // The library uses one error for "no key" and "key lost". Its own key
      // info tells which one it is, and no message is read.
      throw (try? makeKey(alias).keyInfo()) == nil
        ? notFound(alias)
        : pigeonFail(
          "KEY_PERMANENTLY_INVALIDATED",
          "The key of alias \"\(alias)\" is lost or invalidated. Generate the key again.")
    } catch {
      throw pigeonError(error, subject: "P-256")
    }
  }

  func isKeyExist(alias: String) throws -> Bool {
    try checkAlias(alias)
    do {
      return try makeKey(alias).keyInfo() != nil
    } catch {
      throw pigeonError(error, subject: "P-256")
    }
  }

  func deleteKey(alias: String) throws {
    try checkAlias(alias)
    do {
      try makeKey(alias).deleteKey()
    } catch {
      throw pigeonError(error, subject: "P-256")
    }
  }

  // MARK: - Helpers

  /// `requireHardware` is always true: this class has no software fallback. The
  /// public key form is fixed to X.509, the form of the Android library.
  private func makeKey(_ alias: String) throws -> P256AgreementKey {
    try P256AgreementKey(
      configuration: P256AgreementConfiguration(
        service: alias, requireHardware: true, publicKeyEncoding: .subjectPublicKeyInfo))
  }

  private func notFound(_ alias: String) -> CryptoVaultPigeonError {
    pigeonFail("KEY_NOT_FOUND", "Nothing is stored under alias \"\(alias)\"")
  }
}
