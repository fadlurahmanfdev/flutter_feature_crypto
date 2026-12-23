import 'package:crypto_vault/src/config/crypto_vault_ecdh_android_key_options.dart';

/// Options for a P-256 agreement key kept in secure hardware.
///
/// Android and iOS do not share a setting. iOS has none that the app can set:
/// the class always requires the Secure Enclave. A field for iOS can be added
/// without breaking callers.
class CryptoVaultEcdhKeyOptions {
  /// Android only. Required, because the hardware level has no default.
  final CryptoVaultEcdhAndroidKeyOptions android;

  const CryptoVaultEcdhKeyOptions({required this.android});
}
