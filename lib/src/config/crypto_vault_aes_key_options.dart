import 'package:crypto_vault/src/config/crypto_vault_aes_android_key_options.dart';
import 'package:crypto_vault/src/config/crypto_vault_aes_ios_key_options.dart';

/// Options for an AES-256-GCM key kept by the platform.
///
/// Android and iOS do not share a setting, because the two libraries differ on
/// each one. Both objects are always accepted, and each platform reads only its
/// own.
class CryptoVaultAesKeyOptions {
  /// Android only.
  final CryptoVaultAesAndroidKeyOptions android;

  /// iOS only. The Swift library has no defaults, so you must give them. An
  /// app that runs on Android only still passes this, and Android ignores it.
  final CryptoVaultAesIosKeyOptions ios;

  const CryptoVaultAesKeyOptions({
    this.android = const CryptoVaultAesAndroidKeyOptions(),
    required this.ios,
  });
}
