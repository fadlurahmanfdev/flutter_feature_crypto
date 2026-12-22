import 'dart:typed_data';

import 'package:crypto_vault/src/common/crypto_vault_key_pair.dart';
import 'package:crypto_vault/src/api/unknown/crypto_vault_rsa_default.dart';
import 'package:crypto_vault/src/api/unknown/crypto_vault_rsa_encryption_padding.dart';
import 'package:crypto_vault/src/api/unknown/crypto_vault_rsa_signature_padding.dart';

/// RSA with keys held by your code. Works on every platform.
///
/// Public keys are X.509 DER, private keys PKCS#8 DER. Prefer
/// `CryptoVaultRsaKeyStore` when the private key can stay on the device.
/// Every failure is thrown as a `CryptoVaultException`.
abstract class CryptoVaultRsa {
  factory CryptoVaultRsa() = CryptoVaultRsaDefault;

  /// [keySize] must be 2048, 3072 or 4096.
  Future<CryptoVaultKeyPair> generateKey({int keySize = 2048});

  /// Encrypts a short message, such as another key.
  Future<Uint8List> encrypt({
    required Uint8List publicKey,
    required Uint8List plainText,
    CryptoVaultRsaEncryptionPadding padding =
        CryptoVaultRsaEncryptionPadding.oaepSha256,
  });

  Future<Uint8List> decrypt({
    required Uint8List privateKey,
    required Uint8List encrypted,
    CryptoVaultRsaEncryptionPadding padding =
        CryptoVaultRsaEncryptionPadding.oaepSha256,
  });

  Future<Uint8List> sign({
    required Uint8List privateKey,
    required Uint8List data,
    CryptoVaultRsaSignaturePadding padding = CryptoVaultRsaSignaturePadding.pss,
  });

  /// Returns `false` for a signature that is malformed or does not match.
  Future<bool> verify({
    required Uint8List publicKey,
    required Uint8List data,
    required Uint8List signature,
    CryptoVaultRsaSignaturePadding padding = CryptoVaultRsaSignaturePadding.pss,
  });
}
