import 'dart:convert';

import 'package:crypto_vault/crypto_vault.dart';
import 'package:example/data/dto/model/example_log.dart';

const _message = 'Passw0rd!';

Future<void> aesSoftwareExample(ExampleLog out) async {
  final aes = CryptoVaultAes();
  out.text('Mode', 'AES-256-GCM');
  out.text('Plain text', _message);

  final key = aes.generateKey();
  out.bytes('Secret key', key);

  final encrypted = await aes.encrypt(
    key: key,
    plainText: utf8.encode(_message),
  );
  out.bytes('IV', encrypted.ivBytes);
  out.bytes('Cipher text and tag', encrypted.encryptedBytes);

  final decrypted = await aes.decrypt(
    key: key,
    encrypted: encrypted.encryptedBytes,
    iv: encrypted.ivBytes,
  );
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

  final encrypted = await keyStore.encrypt(
    alias: alias,
    plainText: utf8.encode(_message),
  );
  out.bytes('IV', encrypted.ivBytes);
  out.bytes('Cipher text and tag', encrypted.encryptedBytes);

  final decrypted = await keyStore.decrypt(
    alias: alias,
    encrypted: encrypted.encryptedBytes,
    iv: encrypted.ivBytes,
  );
  out.text('Decrypted', utf8.decode(decrypted));
}
