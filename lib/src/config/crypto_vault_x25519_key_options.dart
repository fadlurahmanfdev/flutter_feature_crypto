import 'package:crypto_vault/src/config/crypto_vault_x25519_android_key_options.dart';

/// Options for an X25519 hardware key. iOS has no setting that the app can set.
class CryptoVaultX25519KeyOptions {
  /// Android only.
  final CryptoVaultX25519AndroidKeyOptions android;

  const CryptoVaultX25519KeyOptions({
    this.android = const CryptoVaultX25519AndroidKeyOptions(),
  });
}
