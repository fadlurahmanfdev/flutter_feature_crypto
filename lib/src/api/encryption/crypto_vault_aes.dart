import 'dart:typed_data';

import 'package:crypto_vault/src/internal/crypto_vault_aes_default.dart';

/// AES-256-GCM with a key held by your code. Works on every platform.
///
/// Prefer `CryptoVaultAesHardwareKey` when the key can stay on the device. Here
/// the key is plain bytes in your app, and Dart cannot erase copies of a
/// `Uint8List`. Use this class when the key must be exportable.
/// Every failure is thrown as a `CryptoVaultException`.
///
/// What this class does (flow):
/// - Uses AES-256-GCM with a 12-byte nonce and a 16-byte tag. Nothing else can
///   be chosen.
/// - Makes a new random nonce for every [encrypt]. You never pass one in.
/// - Returns one payload, `| nonce (12) | cipher text | tag (16) |`. It is the
///   same on Android, on iOS and here, and any AES-256-GCM library can open it.
///   It adds no version, key ID or label.
/// - Authenticates the `aad` bytes you pass, as they are.
/// - Refuses a key that is not 32 bytes and a plain text over 16 MiB.
/// - Gives the same `integrityCheckFailed` for every payload it cannot open.
///
/// What your app decides (contract):
/// - What `aad` holds, such as a label for the flow, a key ID and a record ID.
///   Both sides pass the same bytes. It may be empty, but a different value
///   for every flow is the safe use.
/// - How the payload is packed. A version or a key ID in front of it is yours.
/// - How many messages one key may protect. A random 96-bit nonce is safe for
///   about 2^32 messages per key. This class cannot count them, so count them
///   and change the key before that.
/// - How big data is split. Put the chunk index and a "last chunk" flag into
///   the `aad` of each chunk.
/// - Where keys come from. Use one key for one purpose only, and never use a
///   password as a key. Derive a key from it first.
abstract class CryptoVaultAes {
  factory CryptoVaultAes() = CryptoVaultAesDefault;

  /// Returns 32 random bytes, which is an AES-256 key.
  Uint8List generateKey();

  /// Encrypts [plainText] with [key] and returns the payload.
  ///
  /// [key] must be 32 bytes (`invalidKey`). [plainText] is at most 16 MiB
  /// (`invalidArgument`). [aad] is context that your app chooses to say what
  /// the message is for, such as `com.example.notes/v1/note/42`. It is
  /// authenticated, not encrypted, and it is not stored in the payload, but
  /// [decrypt] needs the same bytes.
  Future<Uint8List> encrypt({
    required Uint8List key,
    required Uint8List plainText,
    required Uint8List aad,
  });

  /// Opens a payload from [encrypt] and returns the plain text.
  ///
  /// Throws `integrityCheckFailed`, always with the same message, when the
  /// payload is too short or too long, was changed, or when [key] or [aad]
  /// differ from the ones used to encrypt. A [key] that is not 32 bytes throws
  /// `invalidKey`.
  Future<Uint8List> decrypt({
    required Uint8List key,
    required Uint8List payload,
    required Uint8List aad,
  });
}
