import 'dart:typed_data';

import 'package:crypto_vault/src/common/crypto_vault_key_pair.dart';
import 'package:crypto_vault/src/x25519/crypto_vault_x25519_default.dart';

/// X25519 key agreement (RFC 7748) with keys held by your code. Works on every
/// platform. Private and public keys are 32 bytes.
///
/// X25519 does not prove who a public key belongs to. Get the peer's key from a
/// source you trust, or verify a signature on it. Every failure is thrown as a
/// `CryptoVaultException`.
abstract class CryptoVaultX25519 {
  factory CryptoVaultX25519() = CryptoVaultX25519Default;

  Future<CryptoVaultKeyPair> generateKey();

  /// The raw 32-byte shared secret. It is not uniformly random, so do not use it
  /// as a key: prefer [deriveAesKey].
  Future<Uint8List> generateSharedSecret({
    required Uint8List privateKey,
    required Uint8List peerPublicKey,
  });

  /// The shared secret passed through HKDF-SHA256, giving a 32-byte AES key.
  ///
  /// [info] is your app's label for what the key is for, such as
  /// `com.example.chat/v1/session-key`. Both sides must pass the same [info]
  /// and [salt].
  Future<Uint8List> deriveAesKey({
    required Uint8List privateKey,
    required Uint8List peerPublicKey,
    required Uint8List info,
    Uint8List? salt,
  });
}
