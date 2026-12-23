import 'dart:convert';

import 'package:crypto_vault/crypto_vault.dart';
import 'package:example/data/dto/model/example_log.dart';

const _content = 'login as user-42';

/// Signs and verifies with a key held by the app.
Future<void> ecdsaSoftwareRunner(ExampleLog out) async {
  final ecdsa = CryptoVaultEcdsa();
  final data = utf8.encode(_content);
  final keyPair = await ecdsa.generateKey();
  out.text('Content', _content);
  out.bytes('Public key', keyPair.publicKeyBytes);

  final signature =
      await ecdsa.sign(privateKey: keyPair.privateKeyBytes, data: data);
  out.bytes('Signature', signature);
  out.text(
    'Signature verified',
    await ecdsa.verify(
      publicKey: keyPair.publicKeyBytes,
      data: data,
      signature: signature,
    ),
  );
}

/// Signs with a key that stays in secure hardware. A key from an earlier run is
/// reused. Needs an Android device with StrongBox, or an iPhone with a Secure
/// Enclave.
Future<void> ecdsaHardwareKeyRunner(ExampleLog out) async {
  final hardwareKey = CryptoVaultEcdsaHardwareKey();
  const identifier = 'example.ecdsa.hardware';
  final data = utf8.encode(_content);
  try {
    await hardwareKey.generateKey(
      identifier,
      // The Android library has no default for the level, so the app chooses.
      options: const CryptoVaultEcdsaKeyOptions(
        android: CryptoVaultEcdsaAndroidKeyOptions(
          hardwareLevel: CryptoVaultAndroidHardwareLevel.strongBox,
        ),
      ),
    );
    out.text('Key', 'Generated now');
  } on CryptoVaultException catch (error) {
    if (error.code != CryptoVaultErrorCode.keyAlreadyExists) rethrow;
    out.text('Key', 'Already on this device');
  }
  out.text('Content', _content);
  out.bytes('Public key', await hardwareKey.getPublicKey(identifier));

  final signature = await hardwareKey.sign(identifier: identifier, data: data);
  out.bytes('Signature', signature);
  out.text(
    'Signature verified',
    await hardwareKey.verify(
      identifier: identifier,
      data: data,
      signature: signature,
    ),
  );
}
