import 'dart:convert';

import 'package:crypto_vault/crypto_vault.dart';
import 'package:example/data/dto/model/example_log.dart';

const _message = 'Passw0rd!';

Future<void> ed25519SoftwareExample(ExampleLog out) async {
  final ed25519 = CryptoVaultEd25519();
  final data = utf8.encode(_message);
  out.text('Data to sign', _message);

  final keyPair = await ed25519.generateKey();
  out.bytes('Public key', keyPair.publicKeyBytes);
  out.bytes('Private key', keyPair.privateKeyBytes);

  final signature = await ed25519.sign(
    privateKey: keyPair.privateKeyBytes,
    data: data,
  );
  out.bytes('Signature', signature);

  final verified = await ed25519.verify(
    publicKey: keyPair.publicKeyBytes,
    data: data,
    signature: signature,
  );
  out.text('Signature verified', verified);
}

/// Needs Android 13 or newer.
Future<void> ed25519KeyStoreExample(ExampleLog out) async {
  final keyStore = CryptoVaultEd25519KeyStore();
  const alias = 'example.ed25519';
  final data = utf8.encode(_message);
  out.text('Data to sign', _message);
  out.text('Key store alias', alias);

  if (!await keyStore.isKeyExist(alias)) {
    await keyStore.generateKey(alias);
    out.text('Key', 'Generated now');
  } else {
    out.text('Key', 'Already in the key store');
  }
  final publicKey = await keyStore.getPublicKey(alias);
  out.bytes('Public key', publicKey);
  out.text('Private key', 'Cannot be read out of the key store');

  final signature = await keyStore.sign(alias: alias, data: data);
  out.bytes('Signature', signature);

  final verified = await keyStore.verify(
    alias: alias,
    data: data,
    signature: signature,
  );
  out.text('Signature verified', verified);
}
