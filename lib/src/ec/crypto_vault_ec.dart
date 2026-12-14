import 'dart:typed_data';

import 'package:crypto_vault/src/common/crypto_vault_key_pair.dart';
import 'package:crypto_vault/src/ec/crypto_vault_ec_default.dart';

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

  /// Encrypts to a public key (ECIES): ephemeral ECDH, HKDF-SHA256 and
  /// AES-256-GCM. Returns `[4-byte big-endian length][ephemeral public key]
  /// [12-byte IV][cipher text and tag]`.
  Future<Uint8List> encrypt({
    required Uint8List publicKey,
    required Uint8List plainText,
  });

  Future<Uint8List> decrypt({
    required Uint8List privateKey,
    required Uint8List encrypted,
  });

  /// ECDH followed by HKDF-SHA256, giving a 32-byte AES key. [info] is your
  /// app's label for what the key is for; both sides pass the same [info] and
  /// [salt].
  Future<Uint8List> deriveAesKey({
    required Uint8List privateKey,
    required Uint8List peerPublicKey,
    required Uint8List info,
    Uint8List? salt,
  });
}
