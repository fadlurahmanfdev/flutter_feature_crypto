import 'dart:convert';
import 'dart:typed_data';

import 'package:crypto_vault/crypto_vault.dart';
import 'package:example/data/dto/model/example_log.dart';
import 'package:example/domain/contract/x25519_contract.dart';

const _message = 'Passw0rd!';

/// Two parties with keys held by the app. Each agrees with the public key of the
/// other, so both get the same AES key.
Future<void> x25519SoftwareRunner(ExampleLog out) async {
  final x25519 = CryptoVaultX25519();
  final alice = await x25519.generateKey();
  final bob = await x25519.generateKey();
  out.bytes('Alice public key', alice.publicKeyBytes);
  out.bytes('Bob public key', bob.publicKeyBytes);

  final aliceKey = await x25519.deriveAesKey(
    privateKey: alice.privateKeyBytes,
    peerPublicKey: bob.publicKeyBytes,
    info: X25519Contract.info,
    salt: X25519Contract.salt,
  );
  final bobKey = await x25519.deriveAesKey(
    privateKey: bob.privateKeyBytes,
    peerPublicKey: alice.publicKeyBytes,
    info: X25519Contract.info,
    salt: X25519Contract.salt,
  );

  await _sendMessage(out, senderKey: aliceKey, receiverKey: bobKey);
}

/// Bob's private key is protected by the platform. Alice uses a software key.
/// Needs Android 13 or newer, or an iPhone with a Secure Enclave.
Future<void> x25519HardwareKeyRunner(ExampleLog out) async {
  final hardwareKey = CryptoVaultX25519HardwareKey();
  final x25519 = CryptoVaultX25519();
  const identifier = 'example.x25519.hardware';

  // A new key each run, so its public key is at hand on both platforms.
  await CryptoVaultKeyManager().deleteKey(identifier);
  final bobPublicKey = await hardwareKey.generateKey(identifier);
  final alice = await x25519.generateKey();
  out.bytes('Alice public key', alice.publicKeyBytes);
  out.bytes('Bob public key', bobPublicKey);

  final aliceKey = await x25519.deriveAesKey(
    privateKey: alice.privateKeyBytes,
    peerPublicKey: bobPublicKey,
    info: X25519Contract.info,
    salt: X25519Contract.salt,
  );
  final bobKey = await hardwareKey.deriveAesKey(
    identifier: identifier,
    peerPublicKey: alice.publicKeyBytes,
    info: X25519Contract.info,
    salt: X25519Contract.salt,
  );

  await _sendMessage(out, senderKey: aliceKey, receiverKey: bobKey);
}

Future<void> _sendMessage(
  ExampleLog out, {
  required Uint8List senderKey,
  required Uint8List receiverKey,
}) async {
  final aes = CryptoVaultAes();
  out.text('Plain text', _message);
  final encrypted = await aes.encrypt(
    key: senderKey,
    plainText: utf8.encode(_message),
    aad: X25519Contract.info,
  );
  out.bytes('Encrypted by Alice', encrypted);

  final decrypted = await aes.decrypt(
    key: receiverKey,
    payload: encrypted,
    aad: X25519Contract.info,
  );
  out.text('Decrypted', utf8.decode(decrypted));
}
