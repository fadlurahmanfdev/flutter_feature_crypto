import 'dart:convert';
import 'dart:typed_data';

import 'package:crypto_vault/crypto_vault.dart';

/// The contract of this example app for AES. The plugin returns
/// `nonce | cipher text | tag` and nothing else, so what goes into `aad` is a
/// choice of this app.
class AesContract {
  /// The `aad` of one message. Both sides must build the same bytes, and a
  /// message opens only under the record ID it was sealed for.
  static Uint8List aad(String recordId) =>
      Uint8List.fromList(utf8.encode('crypto_vault.example/v1/aes/$recordId'));

  /// Android settings. iOS needs none. A device without the secure hardware
  /// fails with `algorithmNotSupported`.
  static const androidOptions = CryptoVaultAesAndroidKeyOptions(
    hardwareLevel: CryptoVaultAndroidHardwareLevel.strongBox,
  );
}
