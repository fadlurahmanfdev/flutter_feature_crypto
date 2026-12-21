import 'dart:convert';
import 'dart:typed_data';

import 'package:crypto_vault/crypto_vault.dart';

/// The curve of one exchange. The app fixes it. The sender never chooses it, and
/// the recipient never reads it from the message.
enum EcdhSuite {
  x25519(1),
  p256(2);

  /// Goes into `info` and into the signed transcript.
  final int id;

  const EcdhSuite(this.id);

  /// A public key as it goes into `info` and into the transcript: the raw 32
  /// bytes for X25519, and the 65-byte point for P-256 (the X.509 key of the
  /// plugin without its 26-byte header). Two parties that write the same key in
  /// two forms derive different keys, so the contract fixes one.
  Uint8List point(Uint8List publicKey) {
    final length = this == x25519 ? 32 : 91;
    if (publicKey.length != length) {
      throw const CryptoVaultException(
        code: CryptoVaultErrorCode.invalidKey,
        message: 'The public key has the wrong length',
      );
    }
    return this == x25519 ? publicKey : publicKey.sublist(26);
  }
}

/// The contract of this example app for key agreement.
///
/// The plugin agrees and derives with the `salt` and `info` bytes it is given.
/// Everything in this file is a choice of this app. Another app may choose other
/// labels, layouts, limits and lifetimes. The plugin adds none of it.
class EcdhContract {
  /// Names the app, the version of this layout and the kind of flow. A label per
  /// flow gives each flow its own keys.
  static const labelPrefix = 'crypto_vault.example/v1/ecdh';

  /// Version of the layout. It lets the app change the suite later.
  static const version = 1;

  /// One purpose per derived key, one key per direction. A key is never used for
  /// two jobs.
  static const senderToRecipient = 'encrypt sender-to-recipient';
  static const recipientToSender = 'encrypt recipient-to-sender';

  /// How long a challenge can be answered. A real app picks a window that fits
  /// its network.
  static const challengeLifetime = Duration(minutes: 2);
  static const challengeLength = 32;

  /// How many messages one derived key may seal. This example seals one message
  /// per key and per exchange, then both sides drop the key. A real app counts
  /// messages and starts a new exchange before AES-GCM limits are near.
  static const messagesPerKey = 1;

  /// The HKDF salt: fixed, not secret, the same on both sides, and not chosen by
  /// the sender. One salt per flow.
  static Uint8List salt(String flow) =>
      Uint8List.fromList(utf8.encode('$labelPrefix/$flow/salt'));

  /// The HKDF `info` of one derived key. Every field has a length prefix, so two
  /// different inputs never give the same bytes. Public keys come in role order
  /// (sender, then recipient), never sorted by value. Both sides build these
  /// bytes from their own state.
  ///
  /// `| version | suite | label | sender key | recipient key | identifier |
  /// challenge | purpose |`
  static Uint8List info({
    required String flow,
    required EcdhSuite suite,
    required Uint8List senderPublicKey,
    required Uint8List recipientPublicKey,
    required String identifier,
    required Uint8List challenge,
    required String purpose,
  }) =>
      _fields([
        [version],
        [suite.id],
        utf8.encode('$labelPrefix/$flow'),
        suite.point(senderPublicKey),
        suite.point(recipientPublicKey),
        utf8.encode(identifier),
        challenge,
        utf8.encode(purpose),
      ]);

  /// What the sender signs to prove who it is. Agreement authenticates nobody,
  /// so the sender signs both public keys and the challenge with a key that the
  /// recipient registered earlier. It has its own label, so the signature cannot
  /// be used for anything else.
  static Uint8List transcript({
    required String flow,
    required EcdhSuite suite,
    required Uint8List senderPublicKey,
    required Uint8List recipientPublicKey,
    required String identifier,
    required Uint8List challenge,
    required DateTime expiresAt,
  }) =>
      _fields([
        [version],
        [suite.id],
        utf8.encode('$labelPrefix/$flow/transcript'),
        suite.point(senderPublicKey),
        suite.point(recipientPublicKey),
        utf8.encode(identifier),
        challenge,
        (ByteData(8)..setUint64(0, expiresAt.millisecondsSinceEpoch))
            .buffer
            .asUint8List(),
      ]);

  static Uint8List _fields(List<List<int>> fields) {
    final out = BytesBuilder();
    for (final field in fields) {
      out
        ..add((ByteData(2)..setUint16(0, field.length)).buffer.asUint8List())
        ..add(field);
    }
    return out.toBytes();
  }
}
