import 'dart:convert';
import 'dart:io';

import 'package:crypto_vault/crypto_vault.dart';
import 'package:example/data/dto/model/example_log.dart';

/// Encrypts and decrypts with a key held by the app.
Future<void> aesSoftwareRunner(ExampleLog out) async {
  final aes = CryptoVaultAes();
  final key = aes.generateKey();
  out.bytes('Key', key);

  const message = 'Passw0rd!';
  out.text('Plain text', message);

  // Your app decides the aad. The message opens only with the same bytes.
  final aad = utf8.encode('crypto_vault.example/v1/aes/note/42');
  final sealed = await aes.encrypt(
    key: key,
    plainText: utf8.encode(message),
    aad: aad,
  );
  out.bytes('Encrypted (nonce, cipher text, tag)', sealed);

  final opened = await aes.decrypt(key: key, payload: sealed, aad: aad);
  out.text('Decrypted', utf8.decode(opened));

  try {
    await aes.decrypt(
      key: key,
      payload: sealed,
      aad: utf8.encode('crypto_vault.example/v1/aes/note/43'),
    );
    out.text('Opens under another record ID', true);
  } on CryptoVaultException {
    out.text('Opens under another record ID', false);
  }
}

/// Makes a key kept by the platform, then encrypts and decrypts with it. A key
/// from an earlier run is reused.
Future<void> aesHardwareKeyRunner(ExampleLog out) async {
  final aes = CryptoVaultAesHardwareKey();
  const identifier = 'example.aes.hardware';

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
    await aes.generateKey(
      identifier,
      options: const CryptoVaultAesKeyOptions(
        android: CryptoVaultAesAndroidKeyOptions(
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
      await aes.generateKey(
        identifier,
        options: const CryptoVaultAesKeyOptions(
          android: CryptoVaultAesAndroidKeyOptions(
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

  const message = 'Passw0rd!';
  out.text('Plain text', message);

  // Your app decides the aad. The message opens only with the same bytes.
  final aad = utf8.encode('crypto_vault.example/v1/aes/note/42');
  final encrypted = await aes.encrypt(
    identifier: identifier,
    plainText: utf8.encode(message),
    aad: aad,
  );
  out.bytes('Encrypted (nonce, cipher text, tag)', encrypted);

  final decrypted = await aes.decrypt(
    identifier: identifier,
    payload: encrypted,
    aad: aad,
  );
  out.text('Decrypted', utf8.decode(decrypted));

  try {
    await aes.decrypt(
      identifier: identifier,
      payload: encrypted,
      aad: utf8.encode('crypto_vault.example/v1/aes/note/43'),
    );
    out.text('Opens under another record ID', true);
  } on CryptoVaultException {
    out.text('Opens under another record ID', false);
  }
}
