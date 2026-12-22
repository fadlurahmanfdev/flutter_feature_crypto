import 'dart:typed_data';

import 'package:crypto_vault/src/common/crypto_vault_key_pair.dart';
import 'package:crypto_vault/src/api/unknown/crypto_vault_ec_default.dart';

/// EC P-256 with keys held by your code. Works on every platform.
///
/// Public keys are X.509 DER, private keys PKCS#8 DER and signatures
/// DER-encoded ECDSA with SHA-256. This Dart implementation is not constant
/// time: prefer `CryptoVaultEcKeyStore` for long-lived keys. Every failure is
/// thrown as a `CryptoVaultException`.
abstract class CryptoVaultEc {
  factory CryptoVaultEc() = CryptoVaultEcDefault;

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
