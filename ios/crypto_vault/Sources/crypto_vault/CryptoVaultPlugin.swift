import Flutter

public class CryptoVaultPlugin: NSObject, FlutterPlugin {
  public static func register(with registrar: FlutterPluginRegistrar) {
    let messenger = registrar.messenger()
    AesHardwareKeyHostApiSetup.setUp(binaryMessenger: messenger, api: AesHardwareKeyHostApiImpl())
    RsaOaepHardwareKeyHostApiSetup.setUp(
      binaryMessenger: messenger, api: RsaOaepHardwareKeyHostApiImpl())
    RsaPssHardwareKeyHostApiSetup.setUp(
      binaryMessenger: messenger, api: RsaPssHardwareKeyHostApiImpl())
    Ed25519HardwareKeyHostApiSetup.setUp(
      binaryMessenger: messenger, api: Ed25519HardwareKeyHostApiImpl())
    X25519AndroidKeyStoreHostApiSetup.setUp(
      binaryMessenger: messenger, api: X25519AndroidKeyStoreHostApiImpl())
    P256HardwareKeyHostApiSetup.setUp(
      binaryMessenger: messenger, api: P256HardwareKeyHostApiImpl())
    HpkeHostApiSetup.setUp(binaryMessenger: messenger, api: HpkeHostApiImpl())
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
