import CryptoKit
import CryptoVault
import Flutter
import Foundation

/// The identifier is the tag of the P-256 key in the Secure Enclave and the
/// Keychain account of the encrypted X25519 private key. A device without a
/// Secure Enclave fails with `ALGORITHM_NOT_SUPPORTED`.
///
/// `deleteKey` removes the encrypted X25519 key. The Swift library cannot delete
/// the P-256 key, so the next `generateKey` uses it again.
final class X25519HardwareKeyHostApiImpl: X25519HardwareKeyHostApi {

  /// 1. `CryptoVaultECIES.generateSecureEnclaveKey` makes a P-256 key, unless
  ///    one is saved under the tag.
  /// 2. `CryptoVaultX25519.generateKeyPair` makes the X25519 key in software.
  /// 3. `CryptoVaultECIES.encrypt` encrypts the private key with the P-256 key.
  /// 4. `CryptoVaultKeychainManager.save` keeps the encrypted bytes.
  ///
  /// Returns the public key, 32 bytes.
  func generateKey(identifier: String, iosService: String?, options: X25519KeyOptionsMessage) throws
    -> FlutterStandardTypedData
  {
    guard #available(iOS 14.0, *) else {
      throw pigeonFail("ALGORITHM_NOT_SUPPORTED", "X25519 on iOS needs iOS 14")
    }
    try checkAlias(identifier)
    do {
      let keychain = keychainManager(iosService)
      if try keychain.load(account: identifier) != nil {
        throw CryptoVaultError.keyAlreadyExists
      }
      let ecies = CryptoVaultECIES()
      _ = try ecies.generateSecureEnclaveKey(tag: identifier)
      let keyPair = CryptoVaultX25519().generateKeyPair()
      try keychain.save(
        try ecies.encrypt(keyPair.privateKey, tag: identifier), account: identifier)
      return FlutterStandardTypedData(bytes: keyPair.publicKey)
    } catch {
      throw pigeonError(error, subject: "X25519")
    }
  }

  /// The Swift library cannot read a public key from an X25519 private key.
  func getPublicKey(identifier: String, iosService: String?) throws -> FlutterStandardTypedData {
    throw pigeonFail("UNIMPLEMENTED", "getPublicKey is not implemented on iOS yet")
  }

  /// 1. `CryptoVaultECIES.decrypt` opens the saved private key in the enclave.
  /// 2. `CryptoVaultX25519.sharedSecret` agrees with the peer.
  /// 3. `CryptoVaultX25519.deriveKey` derives the AES key.
  func deriveAesKey(
    identifier: String, iosService: String?, peerPublicKey: FlutterStandardTypedData, info: FlutterStandardTypedData,
    salt: FlutterStandardTypedData
  ) throws -> FlutterStandardTypedData {
    guard #available(iOS 14.0, *) else {
      throw pigeonFail("ALGORITHM_NOT_SUPPORTED", "X25519 on iOS needs iOS 14")
    }
    try checkAlias(identifier)
    do {
      guard let encrypted = try keychainManager(iosService).load(account: identifier) else {
        throw pigeonFail("KEY_NOT_FOUND", "No key is stored under identifier \"\(identifier)\"")
      }
      let privateKey = try openStoredKey(encrypted, tag: identifier)
      let secret = try CryptoVaultX25519().sharedSecret(
        privateKey: privateKey, peerPublicKey: peerPublicKey.data)
      let key = CryptoVaultX25519.deriveKey(sharedSecret: secret, salt: salt.data, info: info.data)
      return FlutterStandardTypedData(bytes: key.withUnsafeBytes { Data($0) })
    } catch {
      throw pigeonError(error, subject: "X25519")
    }
  }

  func isKeyExist(identifier: String, iosService: String?) throws -> Bool {
    try checkAlias(identifier)
    do {
      return try keychainManager(iosService).load(account: identifier) != nil
    } catch {
      throw pigeonError(error, subject: "X25519")
    }
  }
}
