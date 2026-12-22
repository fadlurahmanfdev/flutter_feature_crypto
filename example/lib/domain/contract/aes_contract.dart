import 'dart:convert';
import 'dart:typed_data';

import 'package:crypto_vault/crypto_vault.dart';

/// The contract of this example app for AES.
///
/// The plugin returns `nonce | cipher text | tag` and nothing else. Everything
/// in this file is a choice of this app. Another app may choose other labels,
/// widths, limits and options. The plugin adds none of it.
class AesContract {
  /// Names the app, the version of this layout and the kind of flow. A payload
  /// for one flow cannot be opened in another, because the label is in `aad`.
  static const labelPrefix = 'crypto_vault.example/v1/aes';

  /// Version of the payload layout. It lets the app change the suite later.
  static const version = 1;

  /// Layout: `| version (1) | key ID (4, big endian) | nonce | cipher text | tag |`.
  /// The nonce, cipher text and tag are the plugin output, nested unchanged.
  static const headerLength = 1 + 4;

  /// The smallest plugin output: a 12-byte nonce and a 16-byte tag.
  static const minimumSealedLength = 12 + 16;

  /// This app seals at most 1 MiB in one message. The library allows more on
  /// Android and in Dart. Bigger data is split into chunks, and the chunk index
  /// and a "last chunk" flag go into `aad` for every chunk.
  static const maxMessageLength = 1024 * 1024;

  /// Messages one key may seal. Nonces are random, so this stays far below
  /// 2^32. The library cannot count messages, this app does.
  static const messageLimitPerKey = 1 << 30;

  /// The key ID of the first key. A rotation takes the next number.
  static const firstKeyId = 1;

  /// iOS settings. Swift has no defaults for them, so the app picks each one.
  /// The plugin always puts the wrapping key in the Secure Enclave, so a device
  /// without one fails with `algorithmNotSupported`. An app that protects a
  /// high-value key sets `userAuthentication` to `userPresence`.
  static const androidOptions = CryptoVaultAesAndroidKeyOptions(
    hardwareLevel: CryptoVaultAndroidHardwareLevel.strongBox,
  );

  static const iosOptions = CryptoVaultAesIosKeyOptions(
    userAuthentication: CryptoVaultIosUserAuthentication.none,
    dataAccessibility:
        CryptoVaultIosDataAccessibility.whenUnlockedThisDeviceOnly,
  );

  /// The `aad` of one message. Every variable-length field has a length prefix,
  /// so two different inputs never give the same bytes. The key ID is bound
  /// here as well as written in the header, so it cannot be swapped.
  static Uint8List aad({
    required String flow,
    required int keyId,
    required String recordId,
  }) {
    final label = utf8.encode('$labelPrefix/$flow');
    final record = utf8.encode(recordId);
    return (BytesBuilder()
          ..addByte(version)
          ..add(_u32(keyId))
          ..add(_u16(label.length))
          ..add(label)
          ..add(_u16(record.length))
          ..add(record))
        .toBytes();
  }

  /// Puts the header in front of the plugin output.
  static Uint8List pack({required int keyId, required Uint8List sealed}) =>
      (BytesBuilder()
            ..addByte(version)
            ..add(_u32(keyId))
            ..add(sealed))
          .toBytes();

  /// Checks the header before the plugin is called. Any problem ends in the
  /// same error, so the caller cannot tell which check failed.
  static ({int keyId, Uint8List sealed}) unpack(
    Uint8List payload, {
    required bool Function(int keyId) isKnownKey,
  }) {
    if (payload.length >= headerLength + minimumSealedLength &&
        payload[0] == version) {
      final keyId = ByteData.sublistView(payload, 1, 5).getUint32(0);
      if (isKnownKey(keyId)) {
        return (keyId: keyId, sealed: payload.sublist(headerLength));
      }
    }
    throw const CryptoVaultException(
      code: CryptoVaultErrorCode.integrityCheckFailed,
      message: 'Failed to open the payload',
    );
  }

  static void checkSize(Uint8List plainText) {
    if (plainText.length > maxMessageLength) {
      throw const CryptoVaultException(
        code: CryptoVaultErrorCode.invalidArgument,
        message: 'This app seals at most $maxMessageLength bytes at once. '
            'Split the data into chunks.',
      );
    }
  }

  static Uint8List _u32(int value) =>
      (ByteData(4)..setUint32(0, value)).buffer.asUint8List();

  static Uint8List _u16(int value) =>
      (ByteData(2)..setUint16(0, value)).buffer.asUint8List();
}
