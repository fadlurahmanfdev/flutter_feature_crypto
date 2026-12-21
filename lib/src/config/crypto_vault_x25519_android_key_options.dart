/// X25519 key settings for Android. A field left `null` uses the default of the
/// Android library.
///
/// StrongBox is not a setting: it cannot hold X25519 keys, and the Android
/// library refuses it.
class CryptoVaultX25519AndroidKeyOptions {
  /// The key can be used only while the device is unlocked (Android 9+).
  final bool? unlockedDeviceRequired;

  /// A positive value lets the private key be used for that many seconds after
  /// the user unlocks with biometrics or the device credential. This library
  /// shows no prompt.
  final int? userAuthenticationValiditySeconds;

  const CryptoVaultX25519AndroidKeyOptions({
    this.unlockedDeviceRequired,
    this.userAuthenticationValiditySeconds,
  });
}
