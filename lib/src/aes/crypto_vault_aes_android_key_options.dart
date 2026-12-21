/// AES key settings that only Android has. A field left `null` uses the default
/// of the Android library.
class CryptoVaultAesAndroidKeyOptions {
  /// Keep the key in StrongBox (Android 9+). A device without StrongBox fails
  /// with `strongBoxNotSupported`.
  final bool? strongBoxBacked;

  /// The key can only be used while the device is unlocked (Android 9+).
  /// Older versions fail with `algorithmNotSupported`.
  final bool? unlockedDeviceRequired;

  /// `null` means no user authentication. A positive value lets the key be used
  /// for that many seconds after the user unlocks with biometrics or the device
  /// credential. No prompt is shown by this library.
  final int? userAuthenticationValiditySeconds;

  const CryptoVaultAesAndroidKeyOptions({
    this.strongBoxBacked,
    this.unlockedDeviceRequired,
    this.userAuthenticationValiditySeconds,
  });
}
