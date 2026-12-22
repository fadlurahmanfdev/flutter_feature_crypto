import 'dart:typed_data';

import 'package:crypto_vault/src/api/unknown/crypto_vault_rsa_encryption_padding.dart';
import 'package:crypto_vault/src/api/unknown/crypto_vault_rsa_key_options.dart';
import 'package:crypto_vault/src/api/unknown/crypto_vault_rsa_key_store_default.dart';
import 'package:crypto_vault/src/api/unknown/crypto_vault_rsa_signature_padding.dart';

/// RSA with private keys that never leave the platform key store.
/// Public keys are X.509 DER.
///
/// Android uses Android Keystore. iOS is not implemented yet and every method
/// throws [UnimplementedError]. Other failures are thrown as a
/// `CryptoVaultException`.
abstract class CryptoVaultRsaKeyStore {
  factory CryptoVaultRsaKeyStore() = CryptoVaultRsaKeyStoreDefault;

  /// Creates a key pair under [alias], replacing any key already there, and
  /// returns its public key.
  Future<Uint8List> generateKey(
    String alias, {
    CryptoVaultRsaKeyOptions options = const CryptoVaultRsaKeyOptions(),
  });

  Future<Uint8List> getPublicKey(String alias);

  /// [padding] must be the one the key was generated with.
  Future<Uint8List> encrypt({
    required String alias,
    required Uint8List plainText,
    CryptoVaultRsaEncryptionPadding padding =
        CryptoVaultRsaEncryptionPadding.oaepSha256,
  });

  Future<Uint8List> decrypt({
    required String alias,
    required Uint8List encrypted,
    CryptoVaultRsaEncryptionPadding padding =
        CryptoVaultRsaEncryptionPadding.oaepSha256,
  });

  /// [padding] must be the one the key was generated with.
  Future<Uint8List> sign({
    required String alias,
    required Uint8List data,
    CryptoVaultRsaSignaturePadding padding = CryptoVaultRsaSignaturePadding.pss,
  });

  /// Returns `false` for a signature that does not match.
  Future<bool> verify({
    required String alias,
    required Uint8List data,
    required Uint8List signature,
    CryptoVaultRsaSignaturePadding padding = CryptoVaultRsaSignaturePadding.pss,
  });

  Future<bool> isKeyExist(String alias);

  Future<void> deleteKey(String alias);
}
