import 'dart:convert';

import 'package:crypto_vault/crypto_vault.dart';
import 'package:example/data/dto/model/example_log.dart';
import 'package:flutter/foundation.dart' show listEquals;

const _message = 'Passw0rd!';
const _info = 'com.fadlurahmanfdev.example/v1/session-key';

Future<void> ecSoftwareExample(ExampleLog out) async {
  final ec = CryptoVaultEc();
  final data = utf8.encode(_message);
  final info = utf8.encode(_info);
  out.text('Plain text', _message);
  out.text('Info', _info);

  final alice = await ec.generateKey();
  out.bytes('Alice public key', alice.publicKeyBytes);
  out.bytes('Alice private key', alice.privateKeyBytes);
  final bob = await ec.generateKey();
  out.bytes('Bob public key', bob.publicKeyBytes);
  out.bytes('Bob private key', bob.privateKeyBytes);

  // Alice signs.
  final signature = await ec.sign(
    privateKey: alice.privateKeyBytes,
    data: data,
  );
  out.bytes('Signature by Alice', signature);
  out.text(
    'Signature verified',
    await ec.verify(
      publicKey: alice.publicKeyBytes,
      data: data,
      signature: signature,
    ),
  );

  // Encrypt to Bob's public key (ECIES).
  final encrypted = await ec.encrypt(
    publicKey: bob.publicKeyBytes,
    plainText: data,
  );
  out.bytes('Encrypted for Bob', encrypted);
  final decrypted = await ec.decrypt(
    privateKey: bob.privateKeyBytes,
    encrypted: encrypted,
  );
  out.text('Decrypted by Bob', utf8.decode(decrypted));

  // Both sides agree on the same AES key.
  final aliceKey = await ec.deriveAesKey(
    privateKey: alice.privateKeyBytes,
    peerPublicKey: bob.publicKeyBytes,
    info: info,
  );
  out.bytes('Alice AES key', aliceKey);
  final bobKey = await ec.deriveAesKey(
    privateKey: bob.privateKeyBytes,
    peerPublicKey: alice.publicKeyBytes,
    info: info,
  );
  out.bytes('Bob AES key', bobKey);
  out.text('Keys match', listEquals(aliceKey, bobKey));
}

/// Key agreement needs Android 12 or newer.
Future<void> ecKeyStoreExample(ExampleLog out) async {
  final keyStore = CryptoVaultEcKeyStore();
  final ec = CryptoVaultEc();
  const alias = 'example.ec';
  final data = utf8.encode(_message);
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

  final signature = await keyStore.sign(alias: alias, data: data);
  out.bytes('Signature', signature);
  out.text(
    'Signature verified',
    await ec.verify(publicKey: publicKey, data: data, signature: signature),
  );

  final peer = await ec.generateKey();
  out.bytes('Peer public key', peer.publicKeyBytes);
  out.bytes('Peer private key', peer.privateKeyBytes);
  final ownKey = await keyStore.deriveAesKey(
    alias: alias,
    peerPublicKey: peer.publicKeyBytes,
    info: info,
  );
  out.bytes('Key store side AES key', ownKey);
  final peerKey = await ec.deriveAesKey(
    privateKey: peer.privateKeyBytes,
    peerPublicKey: publicKey,
    info: info,
  );
  out.bytes('Peer side AES key', peerKey);
  out.text('Keys match', listEquals(ownKey, peerKey));
}
