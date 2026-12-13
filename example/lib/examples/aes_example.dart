import 'dart:convert';
import 'dart:developer';

import 'package:crypto_vault/crypto_vault.dart';

// Keys are logged on purpose: this is an example app with throwaway keys.
// Never log keys in a real app.

const _message = 'Passw0rd!';

Future<String> aesSoftwareExample() async {
  final aes = CryptoVaultAes();

  final key = aes.generateKey();
  log('AES KEY: ${base64.encode(key)}');

  final encrypted = await aes.encrypt(
    key: key,
    plainText: utf8.encode(_message),
  );
  log('AES IV: ${base64.encode(encrypted.ivBytes)}');
  log('AES ENCRYPTED: ${base64.encode(encrypted.encryptedBytes)}');

  final decrypted = await aes.decrypt(
    key: key,
    encrypted: encrypted.encryptedBytes,
    iv: encrypted.ivBytes,
  );
  log('AES DECRYPTED: ${utf8.decode(decrypted)}');

  return 'Decrypted: ${utf8.decode(decrypted)}\nKeys are in the debug log.';
}

Future<String> aesKeyStoreExample() async {
  final keyStore = CryptoVaultAesKeyStore();
  const alias = 'example.aes';

  if (!await keyStore.isKeyExist(alias)) {
    await keyStore.generateKey(alias);
  }
  // The key itself cannot be read out of the key store.
  log('AES KEY STORE ALIAS: $alias');

  final encrypted = await keyStore.encrypt(
    alias: alias,
    plainText: utf8.encode(_message),
  );
  log('AES IV: ${base64.encode(encrypted.ivBytes)}');
  log('AES ENCRYPTED: ${base64.encode(encrypted.encryptedBytes)}');

  final decrypted = await keyStore.decrypt(
    alias: alias,
    encrypted: encrypted.encryptedBytes,
    iv: encrypted.ivBytes,
  );
  log('AES DECRYPTED: ${utf8.decode(decrypted)}');

  return 'Decrypted: ${utf8.decode(decrypted)}\nDetails are in the debug log.';
}
