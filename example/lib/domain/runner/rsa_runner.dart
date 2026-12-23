import 'dart:convert';

import 'package:crypto_vault/crypto_vault.dart';
import 'package:example/data/dto/model/example_log.dart';

/// Encrypts to a public key and decrypts with the private key.
Future<void> rsaOaepRunner(ExampleLog out) async {
  final oaep = CryptoVaultRsaOaep();
  const message = 'Passw0rd!';
  final keyPair = await oaep.generateKey();
  out.text('Plain text', message);
  out.bytes('Public key', keyPair.publicKeyBytes);

  final encrypted = await oaep.encrypt(
    publicKey: keyPair.publicKeyBytes,
    plainText: utf8.encode(message),
  );
  out.bytes('Cipher text', encrypted);

  final decrypted = await oaep.decrypt(
    privateKey: keyPair.privateKeyBytes,
    encrypted: encrypted,
  );
  out.text('Decrypted', utf8.decode(decrypted));
}

/// Signs with the private key and verifies with the public key.
Future<void> rsaPssRunner(ExampleLog out) async {
  final pss = CryptoVaultRsaPss();
  const message = 'login as user-42';
  final data = utf8.encode(message);
  final keyPair = await pss.generateKey();
  out.text('Content', message);
  out.bytes('Public key', keyPair.publicKeyBytes);

  final signature =
      await pss.sign(privateKey: keyPair.privateKeyBytes, data: data);
  out.bytes('Signature', signature);
  out.text(
    'Signature verified',
    await pss.verify(
      publicKey: keyPair.publicKeyBytes,
      data: data,
      signature: signature,
    ),
  );
}
