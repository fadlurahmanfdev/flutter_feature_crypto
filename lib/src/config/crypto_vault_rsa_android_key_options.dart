/// RSA key settings that only Android has. A field left `null` uses the default
/// of the Android library.
class CryptoVaultRsaAndroidKeyOptions {
  /// Keep the key in StrongBox. StrongBox only makes 2048-bit RSA keys.
  final bool? strongBoxBacked;

  /// The key can be used only while the device is unlocked.
  final bool? unlockedDeviceRequired;

  /// A positive value lets the private key be used for that many seconds after
  /// the user unlocks with biometrics or the device credential. This library
  /// shows no prompt.
  final int? userAuthenticationValiditySeconds;

  const CryptoVaultRsaAndroidKeyOptions({
    this.strongBoxBacked,
    this.unlockedDeviceRequired,
    this.userAuthenticationValiditySeconds,
  });
}
