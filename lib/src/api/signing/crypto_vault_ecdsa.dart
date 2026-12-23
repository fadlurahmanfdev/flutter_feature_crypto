import 'dart:typed_data';

import 'package:crypto_vault/src/common/crypto_vault_key_pair.dart';
import 'package:crypto_vault/src/internal/crypto_vault_ecdsa_default.dart';

/// ECDSA P-256 with keys held by your code. Works on every platform.
///
/// Public keys are X.509 DER (91 bytes). Signatures are ECDSA with SHA-256 as
/// raw `r | s`, 64 bytes, on every platform (the form of JWS `ES256`).
/// Private keys are PKCS#8 DER. Dart cannot erase key bytes, and this code is
/// not constant time: prefer `CryptoVaultEcdsaHardwareKey` for long-lived keys.
/// Every failure is thrown as a `CryptoVaultException`.
///
/// Flow (this class): key generation, signing and verification.
/// Contract (your app): which bytes are signed and whose public key you trust.
abstract class CryptoVaultEcdsa {
  factory CryptoVaultEcdsa() = CryptoVaultEcdsaDefault;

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
