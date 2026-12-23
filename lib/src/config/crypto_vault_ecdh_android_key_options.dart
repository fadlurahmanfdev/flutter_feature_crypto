import 'package:crypto_vault/src/config/crypto_vault_android_hardware_level.dart';

/// P-256 agreement key settings that only Android has. A field left `null` uses
/// the default of the Android library. [hardwareLevel] has no default and is
/// required.
class CryptoVaultEcdhAndroidKeyOptions {
  /// The level of secure hardware the key must live in.
  final CryptoVaultAndroidHardwareLevel hardwareLevel;

  /// The key can be used only while the device is unlocked (Android 9+).
  final bool? unlockedDeviceRequired;

  /// A positive value lets the private key be used for that many seconds after
  /// the user unlocks with biometrics or the device credential. This library
  /// shows no prompt.
  final int? userAuthenticationValiditySeconds;

  const CryptoVaultEcdhAndroidKeyOptions({
    required this.hardwareLevel,
    this.unlockedDeviceRequired,
    this.userAuthenticationValiditySeconds,
  });
}
