import 'dart:convert';
import 'dart:io';

import 'package:crypto_vault/crypto_vault.dart';
import 'package:example/data/dto/model/example_log.dart';

/// Two parties with keys held by the app. Each agrees with the public key of the
/// other, so both get the same AES key.
Future<void> x25519SoftwareRunner(ExampleLog out) async {
  final x25519 = CryptoVaultX25519();
  final alice = await x25519.generateKey();
  out.bytes('Alice public key', alice.publicKeyBytes);
  out.bytes('Alice private key', alice.privateKeyBytes);
  final bob = await x25519.generateKey();
  out.bytes('Bob public key', bob.publicKeyBytes);
  out.bytes('Bob private key', bob.privateKeyBytes);

  // Your app decides salt and info. Both sides must pass the same bytes. A real
  // app also binds both public keys into info, and checks who the peer is.
  final salt = utf8.encode('crypto_vault.example/v1/x25519/salt');
  final info = utf8.encode('crypto_vault.example/v1/x25519/message');

  final aliceKey = await x25519.deriveAesKey(
    privateKey: alice.privateKeyBytes,
    peerPublicKey: bob.publicKeyBytes,
    info: info,
    salt: salt,
  );
  out.bytes('Alice AES key', aliceKey);

  final bobKey = await x25519.deriveAesKey(
    privateKey: bob.privateKeyBytes,
    peerPublicKey: alice.publicKeyBytes,
    info: info,
    salt: salt,
  );
  out.bytes('Bob AES key', bobKey);

  const message = 'Passw0rd!';
  out.text('Plain text', message);

  final aes = CryptoVaultAes();
  final encrypted = await aes.encrypt(
    key: aliceKey,
    plainText: utf8.encode(message),
    aad: info,
  );
  out.bytes('Encrypted by Alice', encrypted);

  final decrypted = await aes.decrypt(
    key: bobKey,
    payload: encrypted,
    aad: info,
  );
  out.text('Decrypted', utf8.decode(decrypted));
}

/// Bob's private key is protected by the platform. Alice uses a software key.
/// Android needs version 13 or newer. StrongBox holds no X25519 key.
Future<void> x25519HardwareKeyRunner(ExampleLog out) async {
  final hardwareKey = CryptoVaultX25519HardwareKey();
  const identifier = 'example.x25519.hardware';

  final hardware = await CryptoVaultKeyManager().isHardwareKeySupported();
  out.text('Hardware supported', hardware);
  if (!hardware) {
    throw const CryptoVaultException(
      code: CryptoVaultErrorCode.algorithmNotSupported,
      message: 'Hardware device not compatible',
    );
  }

  // A new key each run, so its public key is at hand on both platforms.
  await CryptoVaultKeyManager().deleteKey(identifier);
  final bobPublicKey = await hardwareKey.generateKey(identifier);
  out.bytes('Bob public key', bobPublicKey);
  // Android only. getKeyProtectionLevel throws on iOS.
  if (Platform.isAndroid) {
    final level =
        await CryptoVaultKeyManager().getKeyProtectionLevel(identifier);
    out.text('Key protection level', level.name);
  }

  final x25519 = CryptoVaultX25519();
  final alice = await x25519.generateKey();
  out.bytes('Alice public key', alice.publicKeyBytes);

  // Your app decides salt and info. Both sides must pass the same bytes. A real
  // app also binds both public keys into info, and checks who the peer is.
  final salt = utf8.encode('crypto_vault.example/v1/x25519/salt');
  final info = utf8.encode('crypto_vault.example/v1/x25519/message');

  final aliceKey = await x25519.deriveAesKey(
    privateKey: alice.privateKeyBytes,
    peerPublicKey: bobPublicKey,
    info: info,
    salt: salt,
  );
  out.bytes('Alice AES key', aliceKey);

  final bobKey = await hardwareKey.deriveAesKey(
    identifier: identifier,
    peerPublicKey: alice.publicKeyBytes,
    info: info,
    salt: salt,
  );
  out.bytes('Bob AES key', bobKey);

  const message = 'Passw0rd!';
  out.text('Plain text', message);

  final aes = CryptoVaultAes();
  final encrypted = await aes.encrypt(
    key: aliceKey,
    plainText: utf8.encode(message),
    aad: info,
  );
  out.bytes('Encrypted by Alice', encrypted);

  final decrypted = await aes.decrypt(
    key: bobKey,
    payload: encrypted,
    aad: info,
  );
  out.text('Decrypted', utf8.decode(decrypted));
}
