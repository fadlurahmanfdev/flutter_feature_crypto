import 'dart:typed_data';

import 'package:crypto_vault/src/aes/crypto_vault_aes_default.dart';

/// AES-256-GCM with a key held by your code. Works on every platform.
///
/// Prefer `CryptoVaultAesKeyStore` when the key can stay on the device.
/// Every failure is thrown as a `CryptoVaultException`.
///
/// Each call to [encrypt] returns one payload:
/// `| version (1) | nonce (12) | cipher text | tag (16) |`.
/// The nonce is made for you and is never supplied by the caller. The payload
/// is the same on Android, iOS and in this class.
///
/// Rules to follow:
/// - Use one key for one purpose only.
/// - Never use a password as a key. Derive a key from it first.
/// - A random 96-bit nonce is safe for about 2^32 messages per key. Count your
///   messages and change the key before that.
/// - One message holds at most 16 MiB. Split bigger data into chunks and put
///   the chunk index and a "last chunk" flag into the `aad` of each chunk.
abstract class CryptoVaultAes {
  factory CryptoVaultAes() = CryptoVaultAesDefault;

  /// Returns 32 random bytes, which is an AES-256 key.
  Uint8List generateKey();

  /// Encrypts [plainText] with [key] and returns the payload.
  ///
  /// [key] must be 32 bytes (`invalidKey`). [plainText] is at most 16 MiB
  /// (`invalidArgument`). [aad] is required and not empty: context your app
  /// chooses to say what the message is for, such as
  /// `com.example.notes/v1/note/42`. It is not secret and it is not stored in
  /// the payload, but [decrypt] needs the same bytes.
  Future<Uint8List> encrypt({
    required Uint8List key,
    required Uint8List plainText,
    required Uint8List aad,
  });

  /// Opens a payload from [encrypt] and returns the plain text.
  ///
  /// Throws `integrityCheckFailed`, always with the same message, when the
  /// payload is too short, has an unknown version, was changed, or when [key]
  /// or [aad] differ from the ones used to encrypt.
  Future<Uint8List> decrypt({
    required Uint8List key,
    required Uint8List payload,
    required Uint8List aad,
  });
}
