import 'package:crypto_vault/src/config/crypto_vault_rsa_android_key_options.dart';

/// Options for an RSA hardware key. iOS has no setting that the app can set.
class CryptoVaultRsaKeyOptions {
  /// Android only.
  final CryptoVaultRsaAndroidKeyOptions android;

  const CryptoVaultRsaKeyOptions({
    this.android = const CryptoVaultRsaAndroidKeyOptions(),
  });
}
