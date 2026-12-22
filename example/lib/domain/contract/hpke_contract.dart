import 'dart:convert';
import 'dart:typed_data';

/// The contract of this example app for HPKE. The plugin has no `aad` input,
/// so the context of a message goes into `info`. Both sides must build the same
/// bytes, and a message opens only for the record it was sealed for.
class HpkeContract {
  static Uint8List info(String recordId) =>
      Uint8List.fromList(utf8.encode('crypto_vault.example/v1/hpke/$recordId'));
}
