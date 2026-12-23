import 'dart:convert';
import 'dart:typed_data';

import 'package:crypto_vault/crypto_vault.dart';
import 'package:example/data/dto/model/example_log.dart';
import 'package:example/domain/contract/ecdh_contract.dart';

const _message = 'Passw0rd!';

/// Two parties with keys held by the app. Each agrees with the public key of the
/// other, so both get the same AES key.
Future<void> ecdhSoftwareRunner(ExampleLog out) async {
  final ecdh = CryptoVaultEcdh();
  final alice = await ecdh.generateKey();
  final bob = await ecdh.generateKey();
  out.bytes('Alice public key', alice.publicKeyBytes);
  out.bytes('Bob public key', bob.publicKeyBytes);

  final aliceKey = await ecdh.deriveAesKey(
    privateKey: alice.privateKeyBytes,
    peerPublicKey: bob.publicKeyBytes,
    info: EcdhContract.info,
    salt: EcdhContract.salt,
  );
  final bobKey = await ecdh.deriveAesKey(
    privateKey: bob.privateKeyBytes,
    peerPublicKey: alice.publicKeyBytes,
    info: EcdhContract.info,
    salt: EcdhContract.salt,
  );

  await _sendMessage(out, senderKey: aliceKey, receiverKey: bobKey);
}

/// Bob's private key stays in secure hardware. Alice uses a software key. A key
/// from an earlier run is reused. Needs Android 12 or newer with StrongBox, or an
/// iPhone with a Secure Enclave.
Future<void> ecdhHardwareKeyRunner(ExampleLog out) async {
  final hardwareKey = CryptoVaultEcdhHardwareKey();
  final ecdh = CryptoVaultEcdh();
  const alias = 'example.ecdh.hardware';

  try {
    await hardwareKey.generateKey(
      alias,
      // The Android library has no default for the level, so the app chooses.
      options: const CryptoVaultEcdhKeyOptions(
        android: CryptoVaultEcdhAndroidKeyOptions(
          hardwareLevel: CryptoVaultAndroidHardwareLevel.strongBox,
        ),
      ),
    );
    out.text('Key', 'Generated now');
  } on CryptoVaultException catch (error) {
    if (error.code != CryptoVaultErrorCode.keyAlreadyExists) rethrow;
    out.text('Key', 'Already on this device');
  }
  final bobPublicKey = await hardwareKey.getPublicKey(alias);
  final alice = await ecdh.generateKey();
  out.bytes('Alice public key', alice.publicKeyBytes);
  out.bytes('Bob public key', bobPublicKey);

  final aliceKey = await ecdh.deriveAesKey(
    privateKey: alice.privateKeyBytes,
    peerPublicKey: bobPublicKey,
    info: EcdhContract.info,
    salt: EcdhContract.salt,
  );
  final bobKey = await hardwareKey.deriveAesKey(
    alias: alias,
    peerPublicKey: alice.publicKeyBytes,
    info: EcdhContract.info,
    salt: EcdhContract.salt,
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
    aad: EcdhContract.info,
  );
  out.bytes('Encrypted by Alice', encrypted);

  final decrypted = await aes.decrypt(
    key: receiverKey,
    payload: encrypted,
    aad: EcdhContract.info,
  );
  out.text('Decrypted', utf8.decode(decrypted));
}
