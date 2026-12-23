import 'dart:convert';
import 'dart:typed_data';

/// The contract of this example app for X25519. Both sides use the same bytes.
/// The plugin adds none of them. A real app also puts both public keys and a
/// challenge into `info`, and checks who the peer is.
class X25519Contract {
  static final salt = _bytes('crypto_vault.example/v1/x25519/salt');

  /// Also used as the `aad` of the message.
  static final info = _bytes('crypto_vault.example/v1/x25519/message');

  static Uint8List _bytes(String value) =>
      Uint8List.fromList(utf8.encode(value));
}
