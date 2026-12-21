import 'dart:convert';

import 'package:crypto_vault/crypto_vault.dart';
import 'package:example/data/dto/model/example_log.dart';

const _message = 'Passw0rd!';

Future<void> ecSoftwareExample(ExampleLog out) async {
  final ec = CryptoVaultEc();
  final data = utf8.encode(_message);
  out.text('Plain text', _message);

  final alice = await ec.generateKey();
  out.bytes('Alice public key', alice.publicKeyBytes);
  out.bytes('Alice private key', alice.privateKeyBytes);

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
}

/// Signing needs Android 12 or newer.
Future<void> ecKeyStoreExample(ExampleLog out) async {
  final keyStore = CryptoVaultEcKeyStore();
  final ec = CryptoVaultEc();
  const alias = 'example.ec';
  final data = utf8.encode(_message);
  out.text('Plain text', _message);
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
}
