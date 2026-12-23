import 'dart:typed_data';

import 'package:crypto_vault/src/common/crypto_vault_key_pair.dart';
import 'package:crypto_vault/src/internal/crypto_vault_rsa_pss_default.dart';

/// RSA-PSS signatures (SHA-256, 32-byte salt) with keys held by your code.
/// Works on every platform.
///
/// Public keys are X.509 DER, private keys PKCS#8 DER. Every failure is thrown
/// as a `CryptoVaultException`. Dart cannot erase key bytes from memory.
///
/// Flow (this class): key generation, padding and input checks.
/// Contract (your app): where keys are kept and which bytes are signed.
abstract class CryptoVaultRsaPss {
  factory CryptoVaultRsaPss() = CryptoVaultRsaPssDefault;

  /// [keySize] must be 2048, 3072 or 4096. Use the pair for signing only.
  Future<CryptoVaultKeyPair> generateKey({int keySize = 2048});

  Future<Uint8List> sign({
    required Uint8List privateKey,
    required Uint8List data,
  });

  /// Returns `false` for a signature that is malformed or does not match.
  Future<bool> verify({
    required Uint8List publicKey,
    required Uint8List data,
    required Uint8List signature,
  });
}
