import 'dart:convert';
import 'dart:typed_data';

import 'package:crypto_vault/crypto_vault.dart';

/// The contract of this example app for HPKE.
///
/// The plugin seals and opens the bytes it is given, and it returns
/// `enc | cipher text | tag`. Everything in this file is a choice of this app.
/// Another app may choose other labels, layouts, limits and lifetimes. The
/// plugin adds none of it.
class HpkeContract {
  /// Names the app, the version of this layout and the kind of flow. A label per
  /// flow keeps a message for one flow from opening in another.
  static const labelPrefix = 'crypto_vault.example/v1/hpke';

  /// Version of the payload layout. It lets the app change the suite later.
  static const version = 1;

  /// Layout: `| version (1) | sealed (enc, cipher text, tag) |`. The sealed bytes
  /// are the plugin output, carried unchanged. The suite is not in the payload.
  /// The recipient fixes it for the flow and never reads it from the message.
  static const headerLength = 1;

  /// How long one challenge can be answered. A real app picks a window that fits
  /// its network and keeps the replay store at least that long.
  static const challengeLifetime = Duration(minutes: 2);
  static const challengeLength = 32;

  /// This app seals at most 8 KiB of content. Android refuses more than 16 MiB
  /// and iOS has no limit, so the app sets its own.
  static const maxContentLength = 8 * 1024;

  /// The plugin has no `aad` input, so everything that must be bound goes into
  /// `info`: the label of the flow, the identifier, the challenge and its expiry.
  /// Every field has a length prefix, so two different inputs never give the same
  /// bytes. The recipient builds the same bytes from its own state.
  ///
  /// `| label | identifier | challenge | expires at (ms) |`
  static Uint8List info({
    required String flow,
    required String identifier,
    required Uint8List challenge,
    required DateTime expiresAt,
  }) {
    final label = utf8.encode('$labelPrefix/$flow');
    final id = utf8.encode(identifier);
    return (BytesBuilder()
          ..add(_u16(label.length))
          ..add(label)
          ..add(_u16(id.length))
          ..add(id)
          ..add(_u16(challenge.length))
          ..add(challenge)
          ..add(_u64(expiresAt.millisecondsSinceEpoch)))
        .toBytes();
  }

  /// Puts the header in front of the plugin output.
  static Uint8List pack(Uint8List sealed) =>
      (BytesBuilder()
            ..addByte(version)
            ..add(sealed))
          .toBytes();

  /// Checks the version and the length before any key is used. [overhead] is what
  /// the suite adds to the content: 48 bytes for `x25519`, 1136 for `xWing`.
  static Uint8List? unpack(Uint8List payload, {required int overhead}) {
    if (payload.length < headerLength + overhead || payload[0] != version) {
      return null;
    }
    if (payload.length - headerLength - overhead > maxContentLength) return null;
    return payload.sublist(headerLength);
  }

  static void checkSize(Uint8List content) {
    if (content.length > maxContentLength) {
      throw const CryptoVaultException(
        code: CryptoVaultErrorCode.invalidArgument,
        message: 'This app seals at most $maxContentLength bytes of content.',
      );
    }
  }

  /// What each suite adds to the content (`enc` and the 16-byte tag).
  static int overhead(CryptoVaultHpkeSuite suite) =>
      suite == CryptoVaultHpkeSuite.x25519 ? 48 : 1136;

  static Uint8List _u16(int value) =>
      (ByteData(2)..setUint16(0, value)).buffer.asUint8List();

  static Uint8List _u64(int value) =>
      (ByteData(8)..setUint64(0, value)).buffer.asUint8List();
}
