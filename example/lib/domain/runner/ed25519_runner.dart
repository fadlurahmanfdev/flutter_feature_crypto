import 'dart:convert';
import 'dart:io';

import 'package:crypto_vault/crypto_vault.dart';
import 'package:example/data/dto/model/example_log.dart';

// Your app decides the signed bytes. The label keeps a signature made for this
// purpose from being accepted for another.

/// Signs and verifies with a key held by the app.
Future<void> ed25519SoftwareRunner(ExampleLog out) async {
  final ed25519 = CryptoVaultEd25519();
  final keyPair = await ed25519.generateKey();
  out.bytes('Public key', keyPair.publicKeyBytes);
  out.bytes('Private key', keyPair.privateKeyBytes);

  const content = 'login as user-42';
  out.text('Content', content);
  final data = utf8.encode('crypto_vault.example/v1/ed25519/login$content');

  final signature =
      await ed25519.sign(privateKey: keyPair.privateKeyBytes, data: data);
  out.bytes('Signature', signature);

  final verified = await ed25519.verify(
    publicKey: keyPair.publicKeyBytes,
    data: data,
    signature: signature,
  );
  out.text('Signature verified', verified);

  final other = await ed25519.verify(
    publicKey: keyPair.publicKeyBytes,
    data: utf8.encode('crypto_vault.example/v1/ed25519/loginlogin as user-43'),
    signature: signature,
  );
  out.text('Verified with another content', other);
}

/// Signs with a key kept by the platform. A new key each run, because the public
/// key is returned only when the key is made. Android needs version 13 or newer.
/// StrongBox holds no Ed25519 key.
Future<void> ed25519HardwareKeyRunner(ExampleLog out) async {
  final ed25519 = CryptoVaultEd25519HardwareKey();
  const identifier = 'example.ed25519.hardware';

  final hardware = await CryptoVaultKeyManager().isHardwareKeySupported();
  out.text('Hardware supported', hardware);
  if (!hardware) {
    throw const CryptoVaultException(
      code: CryptoVaultErrorCode.algorithmNotSupported,
      message: 'Hardware device not compatible',
    );
  }

  await CryptoVaultKeyManager().deleteKey(identifier);
  final publicKey = await ed25519.generateKey(identifier);
  out.bytes('Public key', publicKey);
  // Android only. getKeyProtectionLevel throws on iOS.
  if (Platform.isAndroid) {
    final level =
        await CryptoVaultKeyManager().getKeyProtectionLevel(identifier);
    out.text('Key protection level', level.name);
  }

  const content = 'login as user-42';
  out.text('Content', content);
  final data = utf8.encode('crypto_vault.example/v1/ed25519/login$content');

  final signature = await ed25519.sign(identifier: identifier, data: data);
  out.bytes('Signature', signature);

  final verified = await ed25519.verify(
    publicKey: publicKey,
    data: data,
    signature: signature,
  );
  out.text('Signature verified', verified);
}
