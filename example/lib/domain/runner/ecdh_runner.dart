import 'dart:convert';
import 'dart:io';

import 'package:crypto_vault/crypto_vault.dart';
import 'package:example/data/dto/model/example_log.dart';

/// Two parties with keys held by the app. Each agrees with the public key of the
/// other, so both get the same AES key.
Future<void> ecdhSoftwareRunner(ExampleLog out) async {
  final ecdh = CryptoVaultEcdh();
  final alice = await ecdh.generateKey();
  out.bytes('Alice public key', alice.publicKeyBytes);
  out.bytes('Alice private key', alice.privateKeyBytes);
  final bob = await ecdh.generateKey();
  out.bytes('Bob public key', bob.publicKeyBytes);
  out.bytes('Bob private key', bob.privateKeyBytes);

  // Your app decides salt and info. Both sides must pass the same bytes. A real
  // app also binds both public keys into info, and checks who the peer is.
  final salt = utf8.encode('crypto_vault.example/v1/ecdh/salt');
  final info = utf8.encode('crypto_vault.example/v1/ecdh/message');

  final aliceKey = await ecdh.deriveAesKey(
    privateKey: alice.privateKeyBytes,
    peerPublicKey: bob.publicKeyBytes,
    info: info,
    salt: salt,
  );
  out.bytes('Alice AES key', aliceKey);

  final bobKey = await ecdh.deriveAesKey(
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

/// Bob's private key stays in secure hardware. Alice uses a software key. A key
/// from an earlier run is reused. Android needs version 12 or newer.
Future<void> ecdhHardwareKeyRunner(ExampleLog out) async {
  final hardwareKey = CryptoVaultEcdhHardwareKey();
  const alias = 'example.ecdh.hardware';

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
    await hardwareKey.generateKey(
      alias,
      options: const CryptoVaultEcdhKeyOptions(
        android: CryptoVaultEcdhAndroidKeyOptions(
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
      await hardwareKey.generateKey(
        alias,
        options: const CryptoVaultEcdhKeyOptions(
          android: CryptoVaultEcdhAndroidKeyOptions(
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
    final level = await CryptoVaultKeyManager().getKeyProtectionLevel(alias);
    out.text('Key protection level', level.name);
  }

  final bobPublicKey = await hardwareKey.getPublicKey(alias);
  out.bytes('Bob public key', bobPublicKey);

  final ecdh = CryptoVaultEcdh();
  final alice = await ecdh.generateKey();
  out.bytes('Alice public key', alice.publicKeyBytes);

  // Your app decides salt and info. Both sides must pass the same bytes. A real
  // app also binds both public keys into info, and checks who the peer is.
  final salt = utf8.encode('crypto_vault.example/v1/ecdh/salt');
  final info = utf8.encode('crypto_vault.example/v1/ecdh/message');

  final aliceKey = await ecdh.deriveAesKey(
    privateKey: alice.privateKeyBytes,
    peerPublicKey: bobPublicKey,
    info: info,
    salt: salt,
  );
  out.bytes('Alice AES key', aliceKey);

  final bobKey = await hardwareKey.deriveAesKey(
    alias: alias,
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
