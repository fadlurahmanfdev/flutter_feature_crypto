import 'dart:convert';
import 'dart:developer';

import 'package:crypto_vault/crypto_vault.dart';
import 'package:flutter/foundation.dart' show listEquals;

// Keys are logged on purpose: this is an example app with throwaway keys.
// Never log keys in a real app.

const _message = 'Passw0rd!';
const _info = 'com.example.app/v1/session-key';

Future<String> ecSoftwareExample() async {
  final ec = CryptoVaultEc();
  final data = utf8.encode(_message);
  final info = utf8.encode(_info);

  final alice = await ec.generateKey();
  final bob = await ec.generateKey();
  _log('EC ALICE PRIVATE KEY', alice.privateKeyBytes);
  _log('EC ALICE PUBLIC KEY', alice.publicKeyBytes);
  _log('EC BOB PRIVATE KEY', bob.privateKeyBytes);
  _log('EC BOB PUBLIC KEY', bob.publicKeyBytes);

  final signature = await ec.sign(
    privateKey: alice.privateKeyBytes,
    data: data,
  );
  final verified = await ec.verify(
    publicKey: alice.publicKeyBytes,
    data: data,
    signature: signature,
  );
  _log('EC SIGNATURE', signature);

  // Encrypt to Bob's public key (ECIES).
  final encrypted = await ec.encrypt(
    publicKey: bob.publicKeyBytes,
    plainText: data,
  );
  _log('EC ENCRYPTED', encrypted);
  final decrypted = await ec.decrypt(
    privateKey: bob.privateKeyBytes,
    encrypted: encrypted,
  );

  // Both sides agree on the same AES key.
  final aliceKey = await ec.deriveAesKey(
    privateKey: alice.privateKeyBytes,
    peerPublicKey: bob.publicKeyBytes,
    info: info,
  );
  final bobKey = await ec.deriveAesKey(
    privateKey: bob.privateKeyBytes,
    peerPublicKey: alice.publicKeyBytes,
    info: info,
  );
  _log('EC ALICE AES KEY', aliceKey);
  _log('EC BOB AES KEY', bobKey);

  return 'Signature verified: $verified\n'
      'Decrypted: ${utf8.decode(decrypted)}\n'
      'Derived keys match: ${listEquals(aliceKey, bobKey)}\n'
      'Keys are in the debug log.';
}

/// Key agreement needs Android 12 or newer.
Future<String> ecKeyStoreExample() async {
  final keyStore = CryptoVaultEcKeyStore();
  final ec = CryptoVaultEc();
  const alias = 'example.ec';
  final data = utf8.encode(_message);
  final info = utf8.encode(_info);

  if (!await keyStore.isKeyExist(alias)) {
    await keyStore.generateKey(alias);
  }
  log('EC KEY STORE ALIAS: $alias');
  // Only the public key can be read; the private key stays in the key store.
  final publicKey = await keyStore.getPublicKey(alias);
  _log('EC PUBLIC KEY', publicKey);

  final signature = await keyStore.sign(alias: alias, data: data);
  _log('EC SIGNATURE', signature);
  final verified = await ec.verify(
    publicKey: publicKey,
    data: data,
    signature: signature,
  );

  final peer = await ec.generateKey();
  _log('EC PEER PRIVATE KEY', peer.privateKeyBytes);
  _log('EC PEER PUBLIC KEY', peer.publicKeyBytes);
  final ownKey = await keyStore.deriveAesKey(
    alias: alias,
    peerPublicKey: peer.publicKeyBytes,
    info: info,
  );
  final peerKey = await ec.deriveAesKey(
    privateKey: peer.privateKeyBytes,
    peerPublicKey: publicKey,
    info: info,
  );
  _log('EC KEY STORE SIDE AES KEY', ownKey);
  _log('EC PEER SIDE AES KEY', peerKey);

  return 'Signature verified: $verified\n'
      'Derived keys match: ${listEquals(ownKey, peerKey)}\n'
      'Details are in the debug log.';
}

void _log(String name, List<int> bytes) =>
    log('$name: ${base64.encode(bytes)}');
