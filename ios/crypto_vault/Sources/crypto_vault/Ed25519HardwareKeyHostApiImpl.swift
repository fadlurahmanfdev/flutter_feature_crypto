import CryptoVault
import Flutter
import Foundation

/// Ed25519 with a seed that a Secure Enclave P-256 key protects. The enclave is
/// required, so a device without one fails with `ALGORITHM_NOT_SUPPORTED`.
///
/// The Swift library does the whole flow in `Ed25519Signer`: it makes the seed,
/// wraps it with the enclave key, keeps only the wrapped bytes in the Keychain,
/// and unwraps the seed for one `sign` call. This file only maps types and
/// errors. The alias is the signer's service name, so one alias holds one key.
/// The message size limit is the library default, because the adapter keeps no
/// state between calls and the app cannot set the limit here. The signature goes
/// back to Dart unchanged.
final class Ed25519HardwareKeyHostApiImpl: Ed25519HardwareKeyHostApi {

  // MARK: - Ed25519HardwareKeyHostApi

  func generateKey(alias: String, options: Ed25519KeyOptionsMessage) throws
    -> FlutterStandardTypedData
  {
    try checkAlias(alias)
    do {
      let info = try makeSigner(alias).generateKey()
      return FlutterStandardTypedData(bytes: info.publicKey)
    } catch {
      throw pigeonError(error, subject: "Ed25519")
    }
  }

  func getPublicKey(alias: String) throws -> FlutterStandardTypedData {
    try checkAlias(alias)
    do {
      guard let info = try makeSigner(alias).keyInfo() else { throw notFound(alias) }
      return FlutterStandardTypedData(bytes: info.publicKey)
    } catch {
      throw pigeonError(error, subject: "Ed25519")
    }
  }

  func sign(alias: String, data: FlutterStandardTypedData) throws -> FlutterStandardTypedData {
    try checkAlias(alias)
    let signer: Ed25519Signer
    do {
      signer = try makeSigner(alias)
      return FlutterStandardTypedData(bytes: try signer.sign(data.data))
    } catch CryptoVaultError.keyUnavailable {
      // The library uses one error for "no key" and "key lost". Its own key
      // info tells which one it is, and no message is read.
      throw (try? makeSigner(alias).keyInfo()) == nil
        ? notFound(alias)
        : pigeonFail(
          "KEY_PERMANENTLY_INVALIDATED",
          "The key of alias \"\(alias)\" is lost or invalidated. Generate the key again.")
    } catch {
      throw pigeonError(error, subject: "Ed25519")
    }
  }

  func isKeyExist(alias: String) throws -> Bool {
    try checkAlias(alias)
    do {
      return try makeSigner(alias).keyInfo() != nil
    } catch {
      throw pigeonError(error, subject: "Ed25519")
    }
  }

  func deleteKey(alias: String) throws {
    try checkAlias(alias)
    do {
      try makeSigner(alias).deleteKey()
    } catch {
      throw pigeonError(error, subject: "Ed25519")
    }
  }

  // MARK: - Helpers

  /// `requireHardware` is always true: this class has no software fallback. The
  /// size limit is left out, so the library default applies.
  private func makeSigner(_ alias: String) throws -> Ed25519Signer {
    try Ed25519Signer(configuration: Ed25519Configuration(service: alias, requireHardware: true))
  }

  private func notFound(_ alias: String) -> CryptoVaultPigeonError {
    pigeonFail("KEY_NOT_FOUND", "Nothing is stored under alias \"\(alias)\"")
  }
}
