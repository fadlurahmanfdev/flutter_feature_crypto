import 'dart:convert';
import 'dart:typed_data';

/// The contract of this example app for Ed25519. The plugin signs the bytes it
/// is given and returns 64 bytes, so what goes into the signed bytes is a
/// choice of this app.
class Ed25519Contract {
  static const _label = 'crypto_vault.example/v1/ed25519/login';

  /// The signed message: the label, then the content. The label keeps a
  /// signature made for this purpose from being accepted for another.
  static Uint8List signedMessage(String content) =>
      Uint8List.fromList(utf8.encode('$_label$content'));
}
