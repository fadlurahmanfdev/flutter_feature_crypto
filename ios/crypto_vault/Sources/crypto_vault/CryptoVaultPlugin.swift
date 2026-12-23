import CryptoVault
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
    X25519HardwareKeyHostApiSetup.setUp(
      binaryMessenger: messenger, api: X25519HardwareKeyHostApiImpl())
    EcdhHardwareKeyHostApiSetup.setUp(
      binaryMessenger: messenger, api: EcdhHardwareKeyHostApiImpl())
    HpkeHostApiSetup.setUp(binaryMessenger: messenger, api: HpkeHostApiImpl())
    EcdsaHardwareKeyHostApiSetup.setUp(
      binaryMessenger: messenger, api: EcdsaHardwareKeyHostApiImpl())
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

private class KeyManagerHostApiImpl: KeyManagerHostApi {
  func isHardwareKeySupported() throws -> Bool {
    CryptoVaultSEKeyManager().isSecureEnclaveAvailable()
  }

  func deleteKey(identifier: String, iosService: String?) throws {
    try deleteStoredKey(identifier, service: iosService, subject: "stored")
  }

  func getKeyProtectionLevel(identifier: String) throws -> KeyProtectionLevelMessage {
    throw pigeonFail("ALGORITHM_NOT_SUPPORTED", "getKeyProtectionLevel is Android only")
  }
}
