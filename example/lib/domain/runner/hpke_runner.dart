import 'dart:convert';

import 'package:crypto_vault/crypto_vault.dart';
import 'package:example/data/dto/model/example_log.dart';

/// HPKE with the X25519 suite. The native library does the work on both
/// platforms. iOS needs version 17.
///
/// A key pair lives for one exchange. The recipient makes it and shares only the
/// public key, the sender encrypts to it, the recipient decrypts once, and the
/// pair is disposed.
Future<void> hpkeRunner(ExampleLog out) async {
  final hpke = CryptoVaultHpke();
  const suite = CryptoVaultHpkeSuite.x25519;
  final supported = await hpke.isSupported(suite);
  out.text('Supported on this device', supported);
  if (!supported) return;

  const message = 'Passw0rd!';
  // Your app decides info. The message opens only with the same bytes.
  final info = utf8.encode('crypto_vault.example/v1/hpke/note/42');

  final pair = await hpke.generateKey(suite: suite);
  try {
    out.bytes('Public key', pair.publicKeyBytes);
    out.text('Plain text', message);

    final encrypted = await hpke.encrypt(
      recipientPublicKey: pair.publicKeyBytes,
      plainText: utf8.encode(message),
      info: info,
      suite: suite,
    );
    out.bytes('Encrypted (enc, cipher text, tag)', encrypted);

    final decrypted = await hpke.decrypt(
      keyPair: pair,
      encrypted: encrypted,
      info: info,
    );
    out.text('Decrypted', utf8.decode(decrypted));
  } finally {
    await pair.dispose();
  }

  // A second pair, because iOS opens a pair once, even when it fails.
  final other = await hpke.generateKey(suite: suite);
  try {
    final encrypted = await hpke.encrypt(
      recipientPublicKey: other.publicKeyBytes,
      plainText: utf8.encode(message),
      info: info,
      suite: suite,
    );
    await hpke.decrypt(
      keyPair: other,
      encrypted: encrypted,
      info: utf8.encode('crypto_vault.example/v1/hpke/note/43'),
    );
    out.text('Opens under another record ID', true);
  } on CryptoVaultException {
    out.text('Opens under another record ID', false);
  } finally {
    await other.dispose();
  }
}
