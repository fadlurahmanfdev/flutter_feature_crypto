import Flutter

public class CryptoVaultPlugin: NSObject, FlutterPlugin {
  public static func register(with registrar: FlutterPluginRegistrar) {
    let messenger = registrar.messenger()
    AesKeyStoreHostApiSetup.setUp(binaryMessenger: messenger, api: AesKeyStoreHostApiImpl())
    RsaKeyStoreHostApiSetup.setUp(binaryMessenger: messenger, api: RsaKeyStoreHostApiImpl())
    Ed25519KeyStoreHostApiSetup.setUp(
      binaryMessenger: messenger, api: Ed25519KeyStoreHostApiImpl())
    X25519KeyStoreHostApiSetup.setUp(
      binaryMessenger: messenger, api: X25519KeyStoreHostApiImpl())
    HpkeXWingHostApiSetup.setUp(
      binaryMessenger: messenger, api: HpkeXWingHostApiImpl())
    EcKeyStoreHostApiSetup.setUp(
      binaryMessenger: messenger, api: EcKeyStoreHostApiImpl())
    KeyManagerHostApiSetup.setUp(binaryMessenger: messenger, api: KeyManagerHostApiImpl())
  }
}

/// Placeholder until the Keychain implementation exists.
private func unimplemented(_ method: String) -> CryptoVaultPigeonError {
  CryptoVaultPigeonError(
    code: "UNIMPLEMENTED",
    message: "\(method) is not implemented on iOS yet",
    details: nil
  )
}

private class AesKeyStoreHostApiImpl: AesKeyStoreHostApi {
  func generateKey(alias: String, options: AesKeyOptionsMessage) throws {
    throw unimplemented("generateKey")
  }

  func encrypt(
    alias: String, plainText: FlutterStandardTypedData, mode: AesModeMessage
  ) throws -> EncryptedDataMessage {
    throw unimplemented("encrypt")
  }

  func decrypt(
    alias: String, encrypted: FlutterStandardTypedData, iv: FlutterStandardTypedData,
    mode: AesModeMessage
  ) throws -> FlutterStandardTypedData {
    throw unimplemented("decrypt")
  }

  func isKeyExist(alias: String) throws -> Bool {
    throw unimplemented("isKeyExist")
  }

  func deleteKey(alias: String) throws {
    throw unimplemented("deleteKey")
  }
}

private class RsaKeyStoreHostApiImpl: RsaKeyStoreHostApi {
  func generateKey(alias: String, options: RsaKeyOptionsMessage) throws -> FlutterStandardTypedData {
    throw unimplemented("generateKey")
  }

  func getPublicKey(alias: String) throws -> FlutterStandardTypedData {
    throw unimplemented("getPublicKey")
  }

  func encrypt(
    alias: String, plainText: FlutterStandardTypedData, padding: RsaEncryptionPaddingMessage
  ) throws -> FlutterStandardTypedData {
    throw unimplemented("encrypt")
  }

  func decrypt(
    alias: String, encrypted: FlutterStandardTypedData, padding: RsaEncryptionPaddingMessage
  ) throws -> FlutterStandardTypedData {
    throw unimplemented("decrypt")
  }

  func sign(
    alias: String, data: FlutterStandardTypedData, padding: RsaSignaturePaddingMessage
  ) throws -> FlutterStandardTypedData {
    throw unimplemented("sign")
  }

  func verify(
    alias: String, data: FlutterStandardTypedData, signature: FlutterStandardTypedData,
    padding: RsaSignaturePaddingMessage
  ) throws -> Bool {
    throw unimplemented("verify")
  }

  func isKeyExist(alias: String) throws -> Bool {
    throw unimplemented("isKeyExist")
  }

  func deleteKey(alias: String) throws {
    throw unimplemented("deleteKey")
  }
}

private class Ed25519KeyStoreHostApiImpl: Ed25519KeyStoreHostApi {
  func generateKey(alias: String, userAuthenticationValiditySeconds: Int64?) throws
    -> FlutterStandardTypedData
  {
    throw unimplemented("generateKey")
  }

  func getPublicKey(alias: String) throws -> FlutterStandardTypedData {
    throw unimplemented("getPublicKey")
  }

  func sign(alias: String, data: FlutterStandardTypedData) throws -> FlutterStandardTypedData {
    throw unimplemented("sign")
  }

  func verify(alias: String, data: FlutterStandardTypedData, signature: FlutterStandardTypedData)
    throws -> Bool
  {
    throw unimplemented("verify")
  }

  func isKeyExist(alias: String) throws -> Bool {
    throw unimplemented("isKeyExist")
  }

  func deleteKey(alias: String) throws {
    throw unimplemented("deleteKey")
  }
}

private class X25519KeyStoreHostApiImpl: X25519KeyStoreHostApi {
  func generateKey(alias: String, userAuthenticationValiditySeconds: Int64?) throws
    -> FlutterStandardTypedData
  {
    throw unimplemented("generateKey")
  }

  func getPublicKey(alias: String) throws -> FlutterStandardTypedData {
    throw unimplemented("getPublicKey")
  }

  func deriveAesKey(
    alias: String, peerPublicKey: FlutterStandardTypedData, info: FlutterStandardTypedData,
    salt: FlutterStandardTypedData
  ) throws -> FlutterStandardTypedData {
    throw unimplemented("deriveAesKey")
  }

  func isKeyExist(alias: String) throws -> Bool {
    throw unimplemented("isKeyExist")
  }

  func deleteKey(alias: String) throws {
    throw unimplemented("deleteKey")
  }
}

private class HpkeXWingHostApiImpl: HpkeXWingHostApi {
  func isSupported() throws -> Bool {
    false
  }

  func generateKey() throws -> HpkeKeyPairMessage {
    throw unimplemented("generateKey")
  }

  func encrypt(
    recipientPublicKey: FlutterStandardTypedData, plainText: FlutterStandardTypedData,
    info: FlutterStandardTypedData
  ) throws -> FlutterStandardTypedData {
    throw unimplemented("encrypt")
  }

  func decrypt(
    privateKey: FlutterStandardTypedData, publicKey: FlutterStandardTypedData,
    encrypted: FlutterStandardTypedData, info: FlutterStandardTypedData
  ) throws -> FlutterStandardTypedData {
    throw unimplemented("decrypt")
  }
}

private class EcKeyStoreHostApiImpl: EcKeyStoreHostApi {
  func generateKey(
    alias: String, strongBoxBacked: Bool, userAuthenticationValiditySeconds: Int64?
  ) throws -> FlutterStandardTypedData {
    throw unimplemented("generateKey")
  }

  func getPublicKey(alias: String) throws -> FlutterStandardTypedData {
    throw unimplemented("getPublicKey")
  }

  func sign(alias: String, data: FlutterStandardTypedData) throws -> FlutterStandardTypedData {
    throw unimplemented("sign")
  }

  func verify(alias: String, data: FlutterStandardTypedData, signature: FlutterStandardTypedData)
    throws -> Bool
  {
    throw unimplemented("verify")
  }

  func deriveAesKey(
    alias: String, peerPublicKey: FlutterStandardTypedData, info: FlutterStandardTypedData,
    salt: FlutterStandardTypedData
  ) throws -> FlutterStandardTypedData {
    throw unimplemented("deriveAesKey")
  }

  func isKeyExist(alias: String) throws -> Bool {
    throw unimplemented("isKeyExist")
  }

  func deleteKey(alias: String) throws {
    throw unimplemented("deleteKey")
  }
}

private class KeyManagerHostApiImpl: KeyManagerHostApi {
  func isStrongBoxSupported() throws -> Bool {
    throw unimplemented("isStrongBoxSupported")
  }
}
