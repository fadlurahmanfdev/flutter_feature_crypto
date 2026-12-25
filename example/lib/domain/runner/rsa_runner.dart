import 'dart:convert';
import 'dart:io';

import 'package:crypto_vault/crypto_vault.dart';
import 'package:example/data/dto/model/example_log.dart';

/// Encrypts to a public key and decrypts with the private key.
Future<void> rsaOaepRunner(ExampleLog out) async {
  final oaep = CryptoVaultRsaOaep();
  final keyPair = await oaep.generateKey();
  out.bytes('Public key', keyPair.publicKeyBytes);
  out.bytes('Private key', keyPair.privateKeyBytes);

  const message = 'Passw0rd!';
  out.text('Plain text', message);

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
  final keyPair = await pss.generateKey();
  out.bytes('Public key', keyPair.publicKeyBytes);
  out.bytes('Private key', keyPair.privateKeyBytes);

  const content = 'login as user-42';
  out.text('Content', content);
  final data = utf8.encode(content);

  final signature =
      await pss.sign(privateKey: keyPair.privateKeyBytes, data: data);
  out.bytes('Signature', signature);

  final verified = await pss.verify(
    publicKey: keyPair.publicKeyBytes,
    data: data,
    signature: signature,
  );
  out.text('Signature verified', verified);
}

/// Decrypts with a private key that the platform protects. A key from an earlier
/// run is reused. Android needs version 15 or newer.
Future<void> rsaOaepHardwareKeyRunner(ExampleLog out) async {
  final oaep = CryptoVaultRsaOaepHardwareKey();
  const identifier = 'example.rsa.oaep';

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
    await oaep.generateKey(
      identifier,
      options: const CryptoVaultRsaKeyOptions(
        android: CryptoVaultRsaAndroidKeyOptions(strongBoxBacked: true),
      ),
    );
    out.text('Key', 'Generated now');
  } on CryptoVaultException catch (error) {
    if (error.code == CryptoVaultErrorCode.keyAlreadyExists) {
      out.text('Key', 'Already on this device');
    } else if (error.code == CryptoVaultErrorCode.strongBoxNotSupported ||
        error.code == CryptoVaultErrorCode.algorithmNotSupported) {
      await oaep.generateKey(
        identifier,
        options: const CryptoVaultRsaKeyOptions(
          android: CryptoVaultRsaAndroidKeyOptions(strongBoxBacked: false),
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

  out.bytes('Public key', await oaep.getPublicKey(identifier));

  const message = 'Passw0rd!';
  out.text('Plain text', message);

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
/// run is reused.
Future<void> rsaPssHardwareKeyRunner(ExampleLog out) async {
  final pss = CryptoVaultRsaPssHardwareKey();
  const identifier = 'example.rsa.pss';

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
    await pss.generateKey(
      identifier,
      options: const CryptoVaultRsaKeyOptions(
        android: CryptoVaultRsaAndroidKeyOptions(strongBoxBacked: true),
      ),
    );
    out.text('Key', 'Generated now');
  } on CryptoVaultException catch (error) {
    if (error.code == CryptoVaultErrorCode.keyAlreadyExists) {
      out.text('Key', 'Already on this device');
    } else if (error.code == CryptoVaultErrorCode.strongBoxNotSupported ||
        error.code == CryptoVaultErrorCode.algorithmNotSupported) {
      await pss.generateKey(
        identifier,
        options: const CryptoVaultRsaKeyOptions(
          android: CryptoVaultRsaAndroidKeyOptions(strongBoxBacked: false),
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

  out.bytes('Public key', await pss.getPublicKey(identifier));

  const content = 'login as user-42';
  out.text('Content', content);
  final data = utf8.encode(content);

  final signature = await pss.sign(identifier: identifier, data: data);
  out.bytes('Signature', signature);

  final verified = await pss.verify(
    identifier: identifier,
    data: data,
    signature: signature,
  );
  out.text('Signature verified', verified);
}
