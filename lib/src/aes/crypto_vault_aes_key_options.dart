import 'package:crypto_vault/src/aes/crypto_vault_aes_mode.dart';

/// Options for an AES key kept in the platform key store.
class CryptoVaultAesKeyOptions {
  /// Key size in bits: 128 or 256.
  final int keySize;

  /// The only mode the key can be used with.
  final CryptoVaultAesMode mode;

  /// Keep the key in StrongBox (Android 9+).
  final bool strongBoxBacked;

  /// `null` means no user authentication. A positive value lets the key be used
  /// for that many seconds after the user unlocks with biometrics or the device
  /// credential. No prompt is shown by this library.
  final int? userAuthenticationValiditySeconds;

  const CryptoVaultAesKeyOptions({
    this.keySize = 256,
    this.mode = CryptoVaultAesMode.gcm,
    this.strongBoxBacked = false,
    this.userAuthenticationValiditySeconds,
  });
}
