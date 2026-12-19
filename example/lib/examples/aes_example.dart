import 'dart:convert';
import 'dart:typed_data';

import 'package:crypto_vault/crypto_vault.dart';
import 'package:example/data/dto/model/example_log.dart';

const _message = 'Passw0rd!';

/// Says what the message is for. Not secret, but decrypt needs the same bytes.
final _aad = Uint8List.fromList(utf8.encode('crypto_vault.example/v1/aes'));

Future<void> aesSoftwareExample(ExampleLog out) async {
  final aes = CryptoVaultAes();
  out.text('Mode', 'AES-256-GCM');
  out.text('Plain text', _message);

  final key = aes.generateKey();
  out.bytes('Secret key', key);

  final payload = await aes.encrypt(
    key: key,
    plainText: Uint8List.fromList(utf8.encode(_message)),
    aad: _aad,
  );
  out.text('aad', utf8.decode(_aad));
  out.bytes('Payload (version, nonce, cipher text, tag)', payload);

  final decrypted = await aes.decrypt(key: key, payload: payload, aad: _aad);
  out.text('Decrypted', utf8.decode(decrypted));
}

Future<void> aesKeyStoreExample(ExampleLog out) async {
  final keyStore = CryptoVaultAesKeyStore();
  const alias = 'example.aes';
  out.text('Mode', 'AES-256-GCM');
  out.text('Plain text', _message);
  out.text('Key store alias', alias);

  if (!await keyStore.isKeyExist(alias)) {
    await keyStore.generateKey(alias);
    out.text('Key', 'Generated now');
  } else {
    out.text('Key', 'Already in the key store');
  }
  out.text('Secret key', 'Cannot be read out of the key store');

  final payload = await keyStore.encrypt(
    alias: alias,
    plainText: Uint8List.fromList(utf8.encode(_message)),
    aad: _aad,
  );
  out.text('aad', utf8.decode(_aad));
  out.bytes('Payload (version, nonce, cipher text, tag)', payload);

  final decrypted = await keyStore.decrypt(
    alias: alias,
    payload: payload,
    aad: _aad,
  );
  out.text('Decrypted', utf8.decode(decrypted));
}
