import 'package:crypto_vault/src/config/crypto_vault_android_hardware_level.dart';

/// ECDSA key settings for Android. A field left `null` uses the default of the
/// Android library.
class CryptoVaultEcdsaAndroidKeyOptions {
  /// Where the key must live. `trustedEnvironment` does not refuse a software
  /// key yet, see [CryptoVaultAndroidHardwareLevel].
  final CryptoVaultAndroidHardwareLevel hardwareLevel;

  /// The key can be used only while the device is unlocked.
  final bool? unlockedDeviceRequired;

  /// A positive value lets the private key be used for that many seconds after
  /// the user unlocks. This library shows no prompt.
  final int? userAuthenticationValiditySeconds;

  const CryptoVaultEcdsaAndroidKeyOptions({
    required this.hardwareLevel,
    this.unlockedDeviceRequired,
    this.userAuthenticationValiditySeconds,
  });
}
