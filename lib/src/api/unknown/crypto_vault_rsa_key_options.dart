import 'package:crypto_vault/src/api/unknown/crypto_vault_rsa_encryption_padding.dart';
import 'package:crypto_vault/src/api/unknown/crypto_vault_rsa_signature_padding.dart';

/// Options for an RSA key kept in the platform key store.
class CryptoVaultRsaKeyOptions {
  /// Key size in bits: 2048, 3072 or 4096.
  final int keySize;

  /// The only encryption padding the key can be used with.
  final CryptoVaultRsaEncryptionPadding encryptionPadding;

  /// The only signature padding the key can be used with.
  final CryptoVaultRsaSignaturePadding signaturePadding;

  /// Keep the key in StrongBox (Android 9+).
  final bool strongBoxBacked;

  /// `null` means no user authentication. A positive value lets the private key
  /// be used for that many seconds after the user unlocks with biometrics or the
  /// device credential. No prompt is shown by this library.
  final int? userAuthenticationValiditySeconds;

  const CryptoVaultRsaKeyOptions({
    this.keySize = 2048,
    this.encryptionPadding = CryptoVaultRsaEncryptionPadding.oaepSha256,
    this.signaturePadding = CryptoVaultRsaSignaturePadding.pss,
    this.strongBoxBacked = false,
    this.userAuthenticationValiditySeconds,
  });
}
