/// AES key settings that only Android has.
class CryptoVaultAesAndroidKeyOptions {
  /// Keep the key in StrongBox (Android 9+).
  final bool strongBoxBacked;

  /// The key can only be used while the device is unlocked (Android 9+).
  /// Older versions fail with `algorithmNotSupported`.
  final bool unlockedDeviceRequired;

  const CryptoVaultAesAndroidKeyOptions({
    this.strongBoxBacked = false,
    this.unlockedDeviceRequired = false,
  });
}
