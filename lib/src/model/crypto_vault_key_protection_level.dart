/// Where a platform key is kept. This is what the device reports and is not a
/// proof to a server.
enum CryptoVaultKeyProtectionLevel {
  /// The key is handled in software.
  software,

  /// In secure hardware of a kind the device cannot name. Android 11 and older
  /// report only this for hardware keys.
  secureHardware,

  /// In the trusted execution environment (TEE).
  trustedEnvironment,

  /// In StrongBox.
  strongBox,

  /// The device does not say.
  unknown,
}
