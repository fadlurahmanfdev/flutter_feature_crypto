import 'package:crypto_vault/src/aes/crypto_vault_aes_android_key_options.dart';
import 'package:crypto_vault/src/aes/crypto_vault_aes_ios_key_options.dart';

/// Options for an AES-256-GCM key kept in the platform key store.
///
/// Settings that exist on both platforms are here. A setting that exists on
/// one platform only is in [android] or [ios]; each platform reads its own.
class CryptoVaultAesKeyOptions {
  /// `null` means no user authentication. A positive value lets the key be used
  /// for that many seconds after the user unlocks with biometrics or the device
  /// credential. No prompt is shown by this library.
  final int? userAuthenticationValiditySeconds;

  /// Android only.
  final CryptoVaultAesAndroidKeyOptions android;

  /// iOS only.
  final CryptoVaultAesIosKeyOptions ios;

  const CryptoVaultAesKeyOptions({
    this.userAuthenticationValiditySeconds,
    this.android = const CryptoVaultAesAndroidKeyOptions(),
    this.ios = const CryptoVaultAesIosKeyOptions(),
  });
}
