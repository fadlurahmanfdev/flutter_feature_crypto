import 'dart:convert';
import 'dart:typed_data';

import 'package:crypto_vault/crypto_vault.dart';
import 'package:example/data/dto/model/example_log.dart';
import 'package:flutter/foundation.dart' show listEquals;

const _message = 'Passw0rd!';
const _info = 'com.fadlurahmanfdev.example/v1/session-key';

Future<void> x25519SoftwareExample(ExampleLog out) async {
  final x25519 = CryptoVaultX25519();
  final info = utf8.encode(_info);
  out.text('Plain text', _message);
  out.text('Info', _info);

  final alice = await x25519.generateKey();
  out.bytes('Alice public key', alice.publicKeyBytes);
  out.bytes('Alice private key', alice.privateKeyBytes);
  final bob = await x25519.generateKey();
  out.bytes('Bob public key', bob.publicKeyBytes);
  out.bytes('Bob private key', bob.privateKeyBytes);

  out.bytes(
    'Alice shared secret',
    await x25519.generateSharedSecret(
      privateKey: alice.privateKeyBytes,
      peerPublicKey: bob.publicKeyBytes,
    ),
  );
  out.bytes(
    'Bob shared secret',
    await x25519.generateSharedSecret(
      privateKey: bob.privateKeyBytes,
      peerPublicKey: alice.publicKeyBytes,
    ),
  );

  final aliceKey = await x25519.deriveAesKey(
    privateKey: alice.privateKeyBytes,
    peerPublicKey: bob.publicKeyBytes,
    info: info,
  );
  out.bytes('Alice AES key', aliceKey);
  final bobKey = await x25519.deriveAesKey(
    privateKey: bob.privateKeyBytes,
    peerPublicKey: alice.publicKeyBytes,
    info: info,
  );
  out.bytes('Bob AES key', bobKey);
  out.text('Keys match', listEquals(aliceKey, bobKey));

  await _sendMessage(out, aliceKey, bobKey);
}

/// Needs Android 13 or newer.
Future<void> x25519KeyStoreExample(ExampleLog out) async {
  final keyStore = CryptoVaultX25519KeyStore();
  final x25519 = CryptoVaultX25519();
  const alias = 'example.x25519';
  final info = utf8.encode(_info);
  out.text('Plain text', _message);
  out.text('Info', _info);
  out.text('Key store alias', alias);

  if (!await keyStore.isKeyExist(alias)) {
    await keyStore.generateKey(alias);
    out.text('Key', 'Generated now');
  } else {
    out.text('Key', 'Already in the key store');
  }
  final publicKey = await keyStore.getPublicKey(alias);
  out.bytes('Key store public key', publicKey);
  out.text('Key store private key', 'Cannot be read out of the key store');

  final peer = await x25519.generateKey();
  out.bytes('Peer public key', peer.publicKeyBytes);
  out.bytes('Peer private key', peer.privateKeyBytes);
  out.text('Shared secret', 'Never leaves the key store side');

  final ownKey = await keyStore.deriveAesKey(
    alias: alias,
    peerPublicKey: peer.publicKeyBytes,
    info: info,
  );
  out.bytes('Key store side AES key', ownKey);
  final peerKey = await x25519.deriveAesKey(
    privateKey: peer.privateKeyBytes,
    peerPublicKey: publicKey,
    info: info,
  );
  out.bytes('Peer side AES key', peerKey);
  out.text('Keys match', listEquals(ownKey, peerKey));

  await _sendMessage(out, ownKey, peerKey);
}

/// One side encrypts with its derived key, the other decrypts with its own.
Future<void> _sendMessage(
  ExampleLog out,
  Uint8List senderKey,
  Uint8List recipientKey,
) async {
  final aes = CryptoVaultAes();
  final aad = Uint8List.fromList(utf8.encode('crypto_vault.example/v1/x25519'));
  final payload = await aes.encrypt(
    key: senderKey,
    plainText: Uint8List.fromList(utf8.encode(_message)),
    aad: aad,
  );
  out.bytes('Payload (version, nonce, cipher text, tag)', payload);
  final decrypted = await aes.decrypt(
    key: recipientKey,
    payload: payload,
    aad: aad,
  );
  out.text('Decrypted', utf8.decode(decrypted));
}
