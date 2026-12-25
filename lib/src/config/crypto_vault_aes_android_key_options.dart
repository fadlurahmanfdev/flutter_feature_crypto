import 'package:crypto_vault/src/config/crypto_vault_android_hardware_level.dart';

/// AES key settings that only Android has. A field left `null` uses the default
/// of the Android library.
class CryptoVaultAesAndroidKeyOptions {
  /// The secure hardware the key must live in. Neither native library has a
  /// default, so you must choose. There is no software fallback. A device
  /// without StrongBox fails with `strongBoxNotSupported` and no key is made.
  /// `trustedEnvironment` does not refuse a software key yet, see
  /// [CryptoVaultAndroidHardwareLevel].
  final CryptoVaultAndroidHardwareLevel hardwareLevel;

  /// The key can only be used while the device is unlocked (Android 9+).
  /// Older versions fail with `algorithmNotSupported`.
  final bool? unlockedDeviceRequired;

  /// `null` means no user authentication. A positive value lets the key be used
  /// for that many seconds after the user unlocks with biometrics or the device
  /// credential. No prompt is shown by this library.
  final int? userAuthenticationValiditySeconds;

  const CryptoVaultAesAndroidKeyOptions({
    required this.hardwareLevel,
    this.unlockedDeviceRequired,
    this.userAuthenticationValiditySeconds,
  });
}
