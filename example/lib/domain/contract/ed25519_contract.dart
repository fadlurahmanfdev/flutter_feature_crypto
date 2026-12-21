import 'dart:convert';
import 'dart:typed_data';

import 'package:crypto_vault/crypto_vault.dart';

/// The contract of this example app for Ed25519.
///
/// The plugin signs the bytes it is given and returns 64 bytes. Everything in
/// this file is a choice of this app. Another app may choose other labels,
/// widths, limits and lifetimes. The plugin adds none of it.
class Ed25519Contract {
  /// Names the app, the version of this layout and the kind of flow. A label per
  /// flow keeps a signature for one flow from working in another.
  static const labelPrefix = 'crypto_vault.example/v1/ed25519';

  /// Version of the payload layout. It lets the app change the suite later.
  static const version = 1;

  /// Layout: `| version (1) | key ID (4, big endian) | signature (64) |`.
  /// The signature is the plugin output, carried unchanged.
  static const headerLength = 1 + 4;
  static const signatureLength = 64;
  static const payloadLength = headerLength + signatureLength;

  /// How long one challenge can be answered. A real app picks a window that fits
  /// its network and keeps the replay store at least that long.
  static const challengeLifetime = Duration(minutes: 2);
  static const challengeLength = 32;

  /// This app signs at most 8 KiB of content. The hardware key signs at most
  /// 16 KiB on Android (the limit of Keystore) and 1 MiB on iOS, and the software
  /// class 16 MiB. A real app signs a digest of bigger content, and puts the
  /// digest in the signed message.
  static const maxContentLength = 8 * 1024;

  /// The key ID of the first key. A rotation takes the next number. One key ID
  /// names one key and one purpose.
  static const firstKeyId = 1;

  /// The signed message. Every field has a fixed place and the variable ones have
  /// a length prefix, so two different inputs never give the same bytes. The
  /// recipient builds the same bytes from its own state.
  ///
  /// `| version | key ID | label | identifier | challenge | expires at (ms) | content |`
  static Uint8List signedMessage({
    required String flow,
    required int keyId,
    required String identifier,
    required Uint8List challenge,
    required DateTime expiresAt,
    required Uint8List content,
  }) {
    final label = utf8.encode('$labelPrefix/$flow');
    final id = utf8.encode(identifier);
    return (BytesBuilder()
          ..addByte(version)
          ..add(_u32(keyId))
          ..add(_u16(label.length))
          ..add(label)
          ..add(_u16(id.length))
          ..add(id)
          ..add(_u16(challenge.length))
          ..add(challenge)
          ..add(_u64(expiresAt.millisecondsSinceEpoch))
          ..add(_u32(content.length))
          ..add(content))
        .toBytes();
  }

  /// Puts the header in front of the plugin output.
  static Uint8List pack({required int keyId, required Uint8List signature}) =>
      (BytesBuilder()
            ..addByte(version)
            ..add(_u32(keyId))
            ..add(signature))
          .toBytes();

  /// Checks the length and the version before any key is loaded.
  static ({int keyId, Uint8List signature})? unpack(Uint8List payload) {
    if (payload.length != payloadLength || payload[0] != version) return null;
    return (
      keyId: ByteData.sublistView(payload, 1, 5).getUint32(0),
      signature: payload.sublist(headerLength),
    );
  }

  static void checkSize(Uint8List content) {
    if (content.length > maxContentLength) {
      throw const CryptoVaultException(
        code: CryptoVaultErrorCode.invalidArgument,
        message: 'This app signs at most $maxContentLength bytes of content. '
            'Sign a digest of bigger content.',
      );
    }
  }

  static Uint8List _u16(int value) =>
      (ByteData(2)..setUint16(0, value)).buffer.asUint8List();

  static Uint8List _u32(int value) =>
      (ByteData(4)..setUint32(0, value)).buffer.asUint8List();

  static Uint8List _u64(int value) =>
      (ByteData(8)..setUint64(0, value)).buffer.asUint8List();
}
