import 'package:crypto_vault/src/config/crypto_vault_aes_android_key_options.dart';

/// Options for an AES-256-GCM key kept by the platform.
///
/// Only Android has settings. iOS needs none and ignores this object.
class CryptoVaultAesKeyOptions {
  /// Android only. The hardware level is required, so an app that runs on iOS
  /// only still passes this, and iOS ignores it.
  final CryptoVaultAesAndroidKeyOptions android;

  const CryptoVaultAesKeyOptions({required this.android});
}
