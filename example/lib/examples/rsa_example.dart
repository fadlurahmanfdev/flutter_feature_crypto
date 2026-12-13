import 'dart:convert';
import 'dart:developer';

import 'package:crypto_vault/crypto_vault.dart';

// Keys are logged on purpose: this is an example app with throwaway keys.
// Never log keys in a real app.

const _message = 'Passw0rd!';

Future<String> rsaSoftwareExample() async {
  final rsa = CryptoVaultRsa();
  final data = utf8.encode(_message);

  final keyPair = await rsa.generateKey();
  log('RSA PUBLIC KEY: ${base64.encode(keyPair.publicKeyBytes)}');
  log('RSA PRIVATE KEY: ${base64.encode(keyPair.privateKeyBytes)}');

  final encrypted = await rsa.encrypt(
    publicKey: keyPair.publicKeyBytes,
    plainText: data,
  );
  log('RSA ENCRYPTED: ${base64.encode(encrypted)}');

  final decrypted = await rsa.decrypt(
    privateKey: keyPair.privateKeyBytes,
    encrypted: encrypted,
  );
  log('RSA DECRYPTED: ${utf8.decode(decrypted)}');

  final signature = await rsa.sign(
    privateKey: keyPair.privateKeyBytes,
    data: data,
  );
  log('RSA SIGNATURE: ${base64.encode(signature)}');

  final verified = await rsa.verify(
    publicKey: keyPair.publicKeyBytes,
    data: data,
    signature: signature,
  );
  log('RSA VERIFIED: $verified');

  return 'Decrypted: ${utf8.decode(decrypted)}\n'
      'Signature verified: $verified\n'
      'Keys are in the debug log.';
}

Future<String> rsaKeyStoreExample() async {
  final keyStore = CryptoVaultRsaKeyStore();
  const alias = 'example.rsa';
  final data = utf8.encode(_message);

  if (!await keyStore.isKeyExist(alias)) {
    await keyStore.generateKey(alias);
  }
  log('RSA KEY STORE ALIAS: $alias');
  // Only the public key can be read; the private key stays in the key store.
  final publicKey = await keyStore.getPublicKey(alias);
  log('RSA PUBLIC KEY: ${base64.encode(publicKey)}');

  final encrypted = await keyStore.encrypt(alias: alias, plainText: data);
  log('RSA ENCRYPTED: ${base64.encode(encrypted)}');

  final decrypted = await keyStore.decrypt(alias: alias, encrypted: encrypted);
  log('RSA DECRYPTED: ${utf8.decode(decrypted)}');

  final signature = await keyStore.sign(alias: alias, data: data);
  log('RSA SIGNATURE: ${base64.encode(signature)}');

  final verified = await keyStore.verify(
    alias: alias,
    data: data,
    signature: signature,
  );
  log('RSA VERIFIED: $verified');

  return 'Decrypted: ${utf8.decode(decrypted)}\n'
      'Signature verified: $verified\n'
      'Details are in the debug log.';
}
