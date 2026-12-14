import 'dart:convert';
import 'dart:developer';

import 'package:crypto_vault/crypto_vault.dart';

// Keys are logged on purpose: this is an example app with throwaway keys.
// Never log keys in a real app.

const _message = 'Passw0rd!';

Future<String> ed25519SoftwareExample() async {
  final ed25519 = CryptoVaultEd25519();
  final data = utf8.encode(_message);

  final keyPair = await ed25519.generateKey();
  log('ED25519 PUBLIC KEY: ${base64.encode(keyPair.publicKeyBytes)}');
  log('ED25519 PRIVATE KEY: ${base64.encode(keyPair.privateKeyBytes)}');

  final signature = await ed25519.sign(
    privateKey: keyPair.privateKeyBytes,
    data: data,
  );
  log('ED25519 SIGNATURE: ${base64.encode(signature)}');

  final verified = await ed25519.verify(
    publicKey: keyPair.publicKeyBytes,
    data: data,
    signature: signature,
  );
  log('ED25519 VERIFIED: $verified');

  return 'Signature verified: $verified\nKeys are in the debug log.';
}

/// Needs Android 13 or newer.
Future<String> ed25519KeyStoreExample() async {
  final keyStore = CryptoVaultEd25519KeyStore();
  const alias = 'example.ed25519';
  final data = utf8.encode(_message);

  if (!await keyStore.isKeyExist(alias)) {
    await keyStore.generateKey(alias);
  }
  log('ED25519 KEY STORE ALIAS: $alias');
  // Only the public key can be read; the private key stays in the key store.
  final publicKey = await keyStore.getPublicKey(alias);
  log('ED25519 PUBLIC KEY: ${base64.encode(publicKey)}');

  final signature = await keyStore.sign(alias: alias, data: data);
  log('ED25519 SIGNATURE: ${base64.encode(signature)}');

  final verified = await keyStore.verify(
    alias: alias,
    data: data,
    signature: signature,
  );
  log('ED25519 VERIFIED: $verified');

  return 'Signature verified: $verified\nDetails are in the debug log.';
}
