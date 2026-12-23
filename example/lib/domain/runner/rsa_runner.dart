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

/// The same steps with a private key that the platform protects. The
/// identifier is the Keystore alias on Android and the Secure Enclave key tag on
/// iOS. A key from an earlier run is reused. Needs Android 15 or newer, or an
/// iPhone with a Secure Enclave.
Future<void> rsaOaepHardwareKeyRunner(ExampleLog out) async {
  final oaep = CryptoVaultRsaOaepHardwareKey();
  const identifier = 'example.rsa.oaep';
  const message = 'Passw0rd!';
  try {
    await oaep.generateKey(identifier);
    out.text('Key', 'Generated now');
  } on CryptoVaultException catch (error) {
    if (error.code != CryptoVaultErrorCode.keyAlreadyExists) rethrow;
    out.text('Key', 'Already on this device');
  }
  out.text('Plain text', message);
  out.bytes('Public key', await oaep.getPublicKey(identifier));

  final encrypted = await oaep.encrypt(
    identifier: identifier,
    plainText: utf8.encode(message),
  );
  out.bytes('Cipher text', encrypted);

  final decrypted =
      await oaep.decrypt(identifier: identifier, encrypted: encrypted);
  out.text('Decrypted', utf8.decode(decrypted));
}

/// Signs with a private key that the platform protects. A key from an earlier
/// run is reused. Needs Android 7 or newer, or an iPhone with a Secure Enclave.
Future<void> rsaPssHardwareKeyRunner(ExampleLog out) async {
  final pss = CryptoVaultRsaPssHardwareKey();
  const identifier = 'example.rsa.pss';
  const message = 'login as user-42';
  final data = utf8.encode(message);
  try {
    await pss.generateKey(identifier);
    out.text('Key', 'Generated now');
  } on CryptoVaultException catch (error) {
    if (error.code != CryptoVaultErrorCode.keyAlreadyExists) rethrow;
    out.text('Key', 'Already on this device');
  }
  out.text('Content', message);
  out.bytes('Public key', await pss.getPublicKey(identifier));

  final signature = await pss.sign(identifier: identifier, data: data);
  out.bytes('Signature', signature);
  out.text(
    'Signature verified',
    await pss.verify(
      identifier: identifier,
      data: data,
      signature: signature,
    ),
  );
}
