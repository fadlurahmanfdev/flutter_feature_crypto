import 'dart:convert';
import 'dart:developer';
import 'dart:typed_data';

import 'package:crypto_vault/crypto_vault.dart';
import 'package:flutter/foundation.dart' show listEquals;

// Keys are logged on purpose: this is an example app with throwaway keys.
// Never log keys in a real app.

const _message = 'Passw0rd!';
const _info = 'com.example.app/v1/session-key';

Future<String> x25519SoftwareExample() async {
  final x25519 = CryptoVaultX25519();
  final info = utf8.encode(_info);

  final alice = await x25519.generateKey();
  final bob = await x25519.generateKey();
  _log('X25519 ALICE PRIVATE KEY', alice.privateKeyBytes);
  _log('X25519 ALICE PUBLIC KEY', alice.publicKeyBytes);
  _log('X25519 BOB PRIVATE KEY', bob.privateKeyBytes);
  _log('X25519 BOB PUBLIC KEY', bob.publicKeyBytes);

  final sharedSecret = await x25519.generateSharedSecret(
    privateKey: alice.privateKeyBytes,
    peerPublicKey: bob.publicKeyBytes,
  );
  _log('X25519 SHARED SECRET', sharedSecret);

  final aliceKey = await x25519.deriveAesKey(
    privateKey: alice.privateKeyBytes,
    peerPublicKey: bob.publicKeyBytes,
    info: info,
  );
  final bobKey = await x25519.deriveAesKey(
    privateKey: bob.privateKeyBytes,
    peerPublicKey: alice.publicKeyBytes,
    info: info,
  );
  _log('X25519 ALICE AES KEY', aliceKey);
  _log('X25519 BOB AES KEY', bobKey);

  return 'Keys match: ${listEquals(aliceKey, bobKey)}\n'
      'Decrypted: ${await _sendMessage(aliceKey, bobKey)}\n'
      'Keys are in the debug log.';
}

/// Needs Android 13 or newer.
Future<String> x25519KeyStoreExample() async {
  final keyStore = CryptoVaultX25519KeyStore();
  final x25519 = CryptoVaultX25519();
  const alias = 'example.x25519';
  final info = utf8.encode(_info);

  if (!await keyStore.isKeyExist(alias)) {
    await keyStore.generateKey(alias);
  }
  log('X25519 KEY STORE ALIAS: $alias');
  // Only the public key can be read; the private key stays in the key store.
  final publicKey = await keyStore.getPublicKey(alias);
  _log('X25519 PUBLIC KEY', publicKey);

  final peer = await x25519.generateKey();
  _log('X25519 PEER PRIVATE KEY', peer.privateKeyBytes);
  _log('X25519 PEER PUBLIC KEY', peer.publicKeyBytes);

  final ownKey = await keyStore.deriveAesKey(
    alias: alias,
    peerPublicKey: peer.publicKeyBytes,
    info: info,
  );
  final peerKey = await x25519.deriveAesKey(
    privateKey: peer.privateKeyBytes,
    peerPublicKey: publicKey,
    info: info,
  );
  _log('X25519 KEY STORE SIDE AES KEY', ownKey);
  _log('X25519 PEER SIDE AES KEY', peerKey);

  return 'Keys match: ${listEquals(ownKey, peerKey)}\n'
      'Decrypted: ${await _sendMessage(ownKey, peerKey)}\n'
      'Details are in the debug log.';
}

/// One side encrypts with its derived key, the other decrypts with its own.
Future<String> _sendMessage(
  Uint8List senderKey,
  Uint8List recipientKey,
) async {
  final aes = CryptoVaultAes();
  final encrypted = await aes.encrypt(
    key: senderKey,
    plainText: utf8.encode(_message),
  );
  final decrypted = await aes.decrypt(
    key: recipientKey,
    encrypted: encrypted.encryptedBytes,
    iv: encrypted.ivBytes,
  );
  return utf8.decode(decrypted);
}

void _log(String name, List<int> bytes) =>
    log('$name: ${base64.encode(bytes)}');
