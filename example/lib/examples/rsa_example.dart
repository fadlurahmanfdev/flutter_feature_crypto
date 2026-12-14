import 'dart:convert';

import 'package:crypto_vault/crypto_vault.dart';
import 'package:example/data/dto/model/example_log.dart';

const _message = 'Passw0rd!';

Future<void> rsaSoftwareExample(ExampleLog out) async {
  final rsa = CryptoVaultRsa();
  final data = utf8.encode(_message);
  out.text('Plain text', _message);
  out.text('Encryption padding', 'OAEP SHA-256');
  out.text('Signature padding', 'PSS SHA-256');

  final keyPair = await rsa.generateKey();
  out.bytes('Public key', keyPair.publicKeyBytes);
  out.bytes('Private key', keyPair.privateKeyBytes);

  final encrypted = await rsa.encrypt(
    publicKey: keyPair.publicKeyBytes,
    plainText: data,
  );
  out.bytes('Cipher text', encrypted);

  final decrypted = await rsa.decrypt(
    privateKey: keyPair.privateKeyBytes,
    encrypted: encrypted,
  );
  out.text('Decrypted', utf8.decode(decrypted));

  final signature = await rsa.sign(
    privateKey: keyPair.privateKeyBytes,
    data: data,
  );
  out.bytes('Signature', signature);

  final verified = await rsa.verify(
    publicKey: keyPair.publicKeyBytes,
    data: data,
    signature: signature,
  );
  out.text('Signature verified', verified);
}

Future<void> rsaKeyStoreExample(ExampleLog out) async {
  final keyStore = CryptoVaultRsaKeyStore();
  const alias = 'example.rsa';
  final data = utf8.encode(_message);
  out.text('Plain text', _message);
  out.text('Encryption padding', 'OAEP SHA-256');
  out.text('Signature padding', 'PSS SHA-256');
  out.text('Key store alias', alias);

  if (!await keyStore.isKeyExist(alias)) {
    await keyStore.generateKey(alias);
    out.text('Key', 'Generated now');
  } else {
    out.text('Key', 'Already in the key store');
  }
  out.bytes('Public key', await keyStore.getPublicKey(alias));
  out.text('Private key', 'Cannot be read out of the key store');

  final encrypted = await keyStore.encrypt(alias: alias, plainText: data);
  out.bytes('Cipher text', encrypted);

  final decrypted = await keyStore.decrypt(alias: alias, encrypted: encrypted);
  out.text('Decrypted', utf8.decode(decrypted));

  final signature = await keyStore.sign(alias: alias, data: data);
  out.bytes('Signature', signature);

  final verified = await keyStore.verify(
    alias: alias,
    data: data,
    signature: signature,
  );
  out.text('Signature verified', verified);
}
