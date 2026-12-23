import 'dart:typed_data';

import 'package:crypto_vault/src/common/crypto_vault_key_pair.dart';
import 'package:crypto_vault/src/internal/crypto_vault_rsa_oaep_default.dart';

/// RSA-OAEP encryption (SHA-256, MGF1 with SHA-256) with keys held by your code.
/// Works on every platform.
///
/// Public keys are X.509 DER, private keys PKCS#8 DER. Every failure is thrown
/// as a `CryptoVaultException`. Dart cannot erase key bytes from memory.
///
/// Flow (this class): key generation, padding and input checks.
/// Contract (your app): where keys are kept and what the plain text means.
abstract class CryptoVaultRsaOaep {
  factory CryptoVaultRsaOaep() = CryptoVaultRsaOaepDefault;

  /// [keySize] must be 2048, 3072 or 4096. Use the pair for encryption only.
  Future<CryptoVaultKeyPair> generateKey({int keySize = 2048});

  /// Encrypts a short message, such as another key: at most 190 bytes with a
  /// 2048-bit key.
  Future<Uint8List> encrypt({
    required Uint8List publicKey,
    required Uint8List plainText,
  });

  Future<Uint8List> decrypt({
    required Uint8List privateKey,
    required Uint8List encrypted,
  });
}
