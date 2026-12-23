import 'dart:typed_data';

import 'package:crypto_vault/src/common/crypto_vault_key_pair.dart';
import 'package:crypto_vault/src/internal/crypto_vault_ecdh_default.dart';

/// ECDH key agreement on NIST P-256 followed by HKDF-SHA256, with keys held by
/// your code. Works on every platform.
///
/// A public key is X.509 SubjectPublicKeyInfo DER (91 bytes) and a private key
/// is PKCS#8 DER. Both sides get the same 32-byte AES key. Use it with
/// `CryptoVaultAes`. Use `CryptoVaultX25519` when no peer requires P-256, and
/// `CryptoVaultEcdhHardwareKey` when the private key must stay in secure
/// hardware. Here the keys are plain bytes in your app, and Dart cannot erase
/// copies of a `Uint8List`, not even of the derived key. This Dart
/// implementation is not constant time. Every failure is thrown as a
/// `CryptoVaultException`.
///
/// What this class does (flow):
/// - Agrees on a secret with the peer, derives a 32-byte key with HKDF-SHA256
///   (RFC 5869) and returns only that key. The raw shared secret is never
///   returned. The secret is the 32-byte x coordinate, left-padded.
/// - Uses the `salt` and `info` bytes you pass as they are and adds nothing. An
///   empty salt means 32 zero bytes, as RFC 5869 says.
/// - Checks the peer public key: it must be exactly an X.509 P-256 key of 91
///   bytes, with an uncompressed point below the field prime that is on the
///   curve. Any other curve, a compressed or hybrid point, a changed header or
///   trailing bytes ends with `invalidKey`.
///
/// What your app decides (contract):
/// - What `info` and `salt` hold: a label for the flow, both public keys in a
///   fixed role order (never sorted by value), an identifier, a challenge and
///   the purpose of the key. Put each public key into `info` in one form on both
///   sides. The 65-byte point (the last 65 bytes of the X.509 key) is the usual
///   choice. Both sides must pass the same bytes, or they derive different keys.
///   Use a different `info` for every key you derive. Prefix each field with its
///   length.
/// - Who the other side is. Agreement does not tell you. Take the peer key from
///   a source you trust, or verify a signature on it, and authenticate each
///   party separately.
/// - How long a key pair lives. A new pair for every exchange gives forward
///   secrecy.
/// - Using one key pair for agreement only, and each derived key for one
///   purpose, with a message limit and a lifetime that you set.
abstract class CryptoVaultEcdh {
  factory CryptoVaultEcdh() = CryptoVaultEcdhDefault;

  /// Creates a key pair from a secure random source.
  Future<CryptoVaultKeyPair> generateKey();

  /// Agrees with [peerPublicKey], derives a 32-byte AES key with HKDF-SHA256 and
  /// returns it.
  ///
  /// [privateKey] is PKCS#8 and [peerPublicKey] is X.509 (`invalidKey`
  /// otherwise). [info] is not secret, may be empty, and a different value for
  /// every derived key is the safe use. [salt] is a fixed value for the flow
  /// that the peer cannot choose. It may be empty. Both sides must pass the same
  /// [info] and [salt].
  Future<Uint8List> deriveAesKey({
    required Uint8List privateKey,
    required Uint8List peerPublicKey,
    required Uint8List info,
    required Uint8List salt,
  });
}
