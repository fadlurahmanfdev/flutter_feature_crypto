import 'package:crypto_vault/src/config/crypto_vault_ed25519_android_key_options.dart';

/// Options for an Ed25519 key kept by the platform.
///
/// Android and iOS do not share a setting. iOS has none that the app can set, so
/// only the Android object exists today. A field for iOS can be added without
/// breaking callers.
class CryptoVaultEd25519KeyOptions {
  /// Android only.
  final CryptoVaultEd25519AndroidKeyOptions android;

  const CryptoVaultEd25519KeyOptions({
    this.android = const CryptoVaultEd25519AndroidKeyOptions(),
  });
}
