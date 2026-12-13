import Flutter

public class CryptoVaultPlugin: NSObject, FlutterPlugin {
  public static func register(with registrar: FlutterPluginRegistrar) {
    let messenger = registrar.messenger()
    AesKeyStoreHostApiSetup.setUp(binaryMessenger: messenger, api: AesKeyStoreHostApiImpl())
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

private class KeyManagerHostApiImpl: KeyManagerHostApi {
  func isStrongBoxSupported() throws -> Bool {
    throw unimplemented("isStrongBoxSupported")
  }
}
