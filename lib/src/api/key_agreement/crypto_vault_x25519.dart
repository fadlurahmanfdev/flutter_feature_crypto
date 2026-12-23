import 'dart:typed_data';

import 'package:crypto_vault/src/common/crypto_vault_key_pair.dart';
import 'package:crypto_vault/src/internal/crypto_vault_x25519_default.dart';

/// X25519 key agreement (RFC 7748) followed by HKDF-SHA256, with keys held by
/// your code. Works on every platform.
///
/// Both keys are 32 raw bytes. Both sides get the same 32-byte AES key. Use it
/// with `CryptoVaultAes`. Use HPKE instead when you only need to encrypt one
/// message to a public key. Prefer a key that stays on the device when the
/// platform can keep one (see `CryptoVaultEcdhHardwareKey`). Here the keys are
/// plain bytes in your app, and Dart cannot erase copies of a `Uint8List`, not
/// even of the derived key. Every failure is thrown as a
/// `CryptoVaultException`.
///
/// What this class does (flow):
/// - Agrees on a secret with the peer, derives a 32-byte key with HKDF-SHA256
///   (RFC 5869) and returns only that key. The raw shared secret is never
///   returned.
/// - Uses the `salt` and `info` bytes you pass as they are and adds nothing. An
///   empty salt means 32 zero bytes, as RFC 5869 says.
/// - Checks that both keys are 32 bytes. It ends with `invalidKey` when the
///   secret is all zero, which a peer key of small order forces.
///
/// What your app decides (contract):
/// - What `info` and `salt` hold: a label for the flow, both public keys in a
///   fixed role order (never sorted by value), an identifier, a challenge and
///   the purpose of the key. Both sides must pass the same bytes, or they derive
///   different keys. Use a different `info` for every key you derive, for
///   example one for each direction. Prefix each field with its length.
/// - Who the other side is. Agreement does not tell you. Take the peer key from
///   a source you trust, or verify a signature on it, and authenticate each
///   party separately, for example with `CryptoVaultEd25519`.
/// - How long a key pair lives. A new pair for every exchange gives forward
///   secrecy.
/// - Using one key pair for agreement only, and each derived key for one
///   purpose, with a message limit and a lifetime that you set.
abstract class CryptoVaultX25519 {
  factory CryptoVaultX25519() = CryptoVaultX25519Default;

  /// Creates a key pair from a secure random source.
  Future<CryptoVaultKeyPair> generateKey();

  /// Agrees with [peerPublicKey], derives a 32-byte AES key with HKDF-SHA256 and
  /// returns it.
  ///
  /// [privateKey] and [peerPublicKey] are 32 bytes each (`invalidKey`
  /// otherwise, also for a peer key of small order). [info] is not secret, may
  /// be empty, and a different value for every derived key is the safe use.
  /// [salt] is a fixed value for the flow that the peer cannot choose. It may be
  /// empty. Both sides must pass the same [info] and [salt].
  Future<Uint8List> deriveAesKey({
    required Uint8List privateKey,
    required Uint8List peerPublicKey,
    required Uint8List info,
    required Uint8List salt,
  });
}
