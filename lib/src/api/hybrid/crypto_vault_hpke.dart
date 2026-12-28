import 'dart:typed_data';

import 'package:crypto_vault/src/config/crypto_vault_hpke_suite.dart';
import 'package:crypto_vault/src/internal/crypto_vault_hpke_default.dart';
import 'package:crypto_vault/src/model/crypto_vault_hpke_key_pair.dart';

/// Hybrid Public Key Encryption (RFC 9180) in base mode with HKDF-SHA256 and
/// AES-256-GCM: anyone with the public key can encrypt, and only the holder of
/// the private key can decrypt. A new ephemeral key is made inside every
/// [encrypt] call. The native libraries do all of the work, so there is no
/// software path in Dart.
///
/// | Suite | Public key | `enc` | Added to the plain text | Where |
/// |---|---|---|---|---|
/// | `x25519` | 32 bytes | 32 bytes | 48 bytes | Android, and iOS 17 or later |
/// | `xWing` | 1216 bytes | 1120 bytes | 1136 bytes | Android 17, or 12+ with SDK extension 22 |
///
/// The payload is `enc | cipher text | tag`, with a 16-byte tag. Any RFC 9180
/// library in base mode with the same suite, the same `info` and an empty `aad`
/// can open it.
///
/// What this class does (flow):
/// - Runs HPKE with the suite you choose and never falls back to another one.
/// - Makes a fresh ephemeral key for every [encrypt], checks the recipient public
///   key, and gives one error for every payload it cannot open.
/// - Passes [info] to HPKE as it is. It has no `aad` input. Put the context in
///   [info] (RFC 9180, section 8.1).
/// - Android refuses a plain text over 16 MiB. iOS has no limit, so a larger
///   payload made on iOS does not open on Android.
/// - A bad recipient key is `invalidKey` on Android and `unknown` on iOS, because
///   the Swift library gives one error for every failure.
///
/// What your app decides (contract):
/// - What [info] holds: a label per flow, an identifier, a challenge. It is
///   authenticated and not encrypted. Use a different value for every flow, and
///   build the same bytes on both sides, with length-prefixed fields. It may be
///   empty. The plugin adds nothing to it.
/// - The payload layout around the output, such as a version byte or a key ID.
/// - Who sent the message. Base mode does not say. Sign it if the recipient must
///   know.
/// - Replay protection, for example a single-use challenge with an expiry.
/// - How long a key pair lives. Make one per exchange and call
///   [CryptoVaultHpkeKeyPair.dispose] when it is done.
/// - Padding, when the plain text length is sensitive.
///
/// Dart cannot erase every copy of a plain text. Keep it in the narrowest scope.
/// Every failure is thrown as a `CryptoVaultException`.
abstract class CryptoVaultHpke {
  factory CryptoVaultHpke() = CryptoVaultHpkeDefault;

  /// Returns true when this device can run [suite]. Android answers for the
  /// crypto provider of the device. iOS answers true for `x25519` on iOS 17 or
  /// later, and false for everything else.
  Future<bool> isSupported(CryptoVaultHpkeSuite suite);

  /// Makes a key pair for the party that decrypts.
  ///
  /// Throws `algorithmNotSupported` when the device cannot run [suite].
  Future<CryptoVaultHpkeKeyPair> generateKey({
    CryptoVaultHpkeSuite suite = CryptoVaultHpkeSuite.x25519,
  });

  /// Returns `enc | cipher text | tag` for [plainText].
  ///
  /// [info] is required and has no default. The result is different every time.
  /// [decrypt] needs the same [info].
  Future<Uint8List> encrypt({
    required Uint8List recipientPublicKey,
    required Uint8List plainText,
    required Uint8List info,
    CryptoVaultHpkeSuite suite = CryptoVaultHpkeSuite.x25519,
  });

  /// Opens a payload from [encrypt] with the suite of [keyPair].
  ///
  /// Fails with `integrityCheckFailed` when the payload was changed or is too
  /// short, or when the key or [info] differ. A pair opens any number of
  /// payloads until it is disposed, so your app rejects replays.
  Future<Uint8List> decrypt({
    required CryptoVaultHpkeKeyPair keyPair,
    required Uint8List encrypted,
    required Uint8List info,
  });
}
