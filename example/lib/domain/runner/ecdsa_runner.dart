import 'dart:convert';
import 'dart:io';

import 'package:crypto_vault/crypto_vault.dart';
import 'package:example/data/dto/model/example_log.dart';

/// Signs and verifies with a key held by the app.
Future<void> ecdsaSoftwareRunner(ExampleLog out) async {
  final ecdsa = CryptoVaultEcdsa();
  final keyPair = await ecdsa.generateKey();
  out.bytes('Public key', keyPair.publicKeyBytes);
  out.bytes('Private key', keyPair.privateKeyBytes);

  const content = 'login as user-42';
  out.text('Content', content);
  final data = utf8.encode(content);

  final signature =
      await ecdsa.sign(privateKey: keyPair.privateKeyBytes, data: data);
  out.bytes('Signature', signature);

  final verified = await ecdsa.verify(
    publicKey: keyPair.publicKeyBytes,
    data: data,
    signature: signature,
  );
  out.text('Signature verified', verified);
}

/// Signs with a key that stays in secure hardware. A key from an earlier run is
/// reused.
Future<void> ecdsaHardwareKeyRunner(ExampleLog out) async {
  final ecdsa = CryptoVaultEcdsaHardwareKey();
  const identifier = 'example.ecdsa.hardware';

  final hardware = await CryptoVaultKeyManager().isHardwareKeySupported();
  out.text('Hardware supported', hardware);
  if (!hardware) {
    throw const CryptoVaultException(
      code: CryptoVaultErrorCode.algorithmNotSupported,
      message: 'Hardware device not compatible',
    );
  }

  // StrongBox first, then without it. iOS ignores this and uses the Secure Enclave.
  try {
    await ecdsa.generateKey(
      identifier,
      options: const CryptoVaultEcdsaKeyOptions(
        android: CryptoVaultEcdsaAndroidKeyOptions(
          hardwareLevel: CryptoVaultAndroidHardwareLevel.strongBox,
        ),
      ),
    );
    out.text('Key', 'Generated now');
  } on CryptoVaultException catch (error) {
    if (error.code == CryptoVaultErrorCode.keyAlreadyExists) {
      out.text('Key', 'Already on this device');
    } else if (error.code == CryptoVaultErrorCode.strongBoxNotSupported ||
        error.code == CryptoVaultErrorCode.algorithmNotSupported) {
      await ecdsa.generateKey(
        identifier,
        options: const CryptoVaultEcdsaKeyOptions(
          android: CryptoVaultEcdsaAndroidKeyOptions(
            hardwareLevel: CryptoVaultAndroidHardwareLevel.trustedEnvironment,
          ),
        ),
      );
      out.text('Key', 'Generated without StrongBox');
    } else {
      rethrow;
    }
  }
  // Android only. getKeyProtectionLevel throws on iOS.
  if (Platform.isAndroid) {
    final level =
        await CryptoVaultKeyManager().getKeyProtectionLevel(identifier);
    out.text('Key protection level', level.name);
  }

  final publicKey = await ecdsa.getPublicKey(identifier);
  out.bytes('Public key', publicKey);

  const content = 'login as user-42';
  out.text('Content', content);
  final data = utf8.encode(content);

  final signature = await ecdsa.sign(identifier: identifier, data: data);
  out.bytes('Signature', signature);

  final verified = await ecdsa.verify(
    identifier: identifier,
    data: data,
    signature: signature,
  );
  out.text('Signature verified', verified);
}
