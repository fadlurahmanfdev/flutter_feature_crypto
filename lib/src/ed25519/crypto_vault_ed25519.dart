import 'dart:typed_data';

import 'package:crypto_vault/src/common/crypto_vault_key_pair.dart';
import 'package:crypto_vault/src/ed25519/crypto_vault_ed25519_default.dart';

/// Ed25519 (RFC 8032) with keys held by your code. Works on every platform.
///
/// A private key is a 32-byte seed, a public key is 32 bytes and a signature is
/// 64 bytes. Prefer `CryptoVaultEd25519KeyStore` when the private key can stay
/// on the device. Every failure is thrown as a `CryptoVaultException`.
abstract class CryptoVaultEd25519 {
  factory CryptoVaultEd25519() = CryptoVaultEd25519Default;

  Future<CryptoVaultKeyPair> generateKey();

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
