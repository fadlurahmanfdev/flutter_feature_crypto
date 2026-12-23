import 'package:crypto_vault/src/config/crypto_vault_ecdsa_android_key_options.dart';

/// Options for an ECDSA hardware key. iOS has no setting that the app can set.
class CryptoVaultEcdsaKeyOptions {
  /// Android only.
  final CryptoVaultEcdsaAndroidKeyOptions android;

  const CryptoVaultEcdsaKeyOptions({required this.android});
}
