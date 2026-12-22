import 'dart:typed_data';

import 'package:crypto_vault/src/common/crypto_vault_key_pair.dart';
import 'package:crypto_vault/src/internal/crypto_vault_ed25519_default.dart';

/// Ed25519 (RFC 8032, pure Ed25519) with keys held by your code. Works on every
/// platform.
///
/// A private key is a 32-byte seed, a public key is 32 bytes and a signature is
/// 64 bytes. Prefer `CryptoVaultEd25519HardwareKey` when the private key can
/// stay on the device. Here the key is plain bytes in your app, and Dart cannot
/// erase copies of a `Uint8List`. Every failure is thrown as a
/// `CryptoVaultException`.
///
/// What this class does (flow):
/// - Signs exactly the bytes you pass and adds nothing. Any standard Ed25519
///   verifier can check the signature. The signature is the same every time for
///   the same key and data. A signature made on iOS may differ byte for byte,
///   and it still verifies.
/// - Refuses data over 16 MiB with `invalidArgument`.
/// - Verifies with a strict profile: the signature is 64 bytes, its scalar half
///   is below the group order, and a small-order point as `R` is refused. A
///   public key that is not 32 bytes, not a canonical encoding, or a small-order
///   point throws `invalidKey`.
///
/// What your app decides (contract):
/// - What the signed bytes hold: a label per flow, a key ID, an identifier, a
///   challenge or message ID, a timestamp and the content. Bind the purpose in
///   them, so a signature for one flow cannot be used in another.
/// - Where the public key of the signer comes from. Use a source you trust, such
///   as a registration that proves the signer holds the private key. Never take
///   the key from the message you verify.
/// - Replay. A signature does not stop it. Put a challenge or message ID in the
///   signed bytes and check it.
/// - What to do with data over 16 MiB: sign a hash of it.
/// - Not using signature bytes as an ID.
abstract class CryptoVaultEd25519 {
  factory CryptoVaultEd25519() = CryptoVaultEd25519Default;

  /// Creates a key pair from a secure random seed.
  Future<CryptoVaultKeyPair> generateKey();

  /// Signs [data] and returns 64 bytes. [privateKey] is the 32-byte seed
  /// (`invalidKey` otherwise). [data] is at most 16 MiB.
  Future<Uint8List> sign({
    required Uint8List privateKey,
    required Uint8List data,
  });

  /// Returns `true` only for a valid signature of [data] by [publicKey].
  ///
  /// Returns `false`, without saying why, for a signature that is not 64 bytes,
  /// fails the strict profile or does not match. Throws `invalidKey` for a
  /// public key that is not valid, and `invalidArgument` for data over 16 MiB.
  Future<bool> verify({
    required Uint8List publicKey,
    required Uint8List data,
    required Uint8List signature,
  });
}
