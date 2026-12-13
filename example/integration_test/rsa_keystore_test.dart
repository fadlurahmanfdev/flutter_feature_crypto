// Needs an Android device or emulator:
// flutter test integration_test/rsa_keystore_test.dart
import 'dart:convert';

import 'package:crypto_vault/crypto_vault.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:integration_test/integration_test.dart';

void main() {
  IntegrationTestWidgetsFlutterBinding.ensureInitialized();

  final keyStore = CryptoVaultRsaKeyStore();
  final software = CryptoVaultRsa();
  const alias = 'crypto_vault.integration_test.rsa';
  final data = utf8.encode('Plain Text RSA');

  tearDown(() => keyStore.deleteKey(alias));

  for (final padding in CryptoVaultRsaEncryptionPadding.values) {
    testWidgets('decrypts ${padding.name} data made in Dart', (_) async {
      final publicKey = await keyStore.generateKey(
        alias,
        options: CryptoVaultRsaKeyOptions(encryptionPadding: padding),
      );
      final fromSoftware = await software.encrypt(
        publicKey: publicKey,
        plainText: data,
        padding: padding,
      );
      final fromKeyStore = await keyStore.encrypt(
        alias: alias,
        plainText: data,
        padding: padding,
      );

      for (final encrypted in [fromSoftware, fromKeyStore]) {
        expect(
          await keyStore.decrypt(
            alias: alias,
            encrypted: encrypted,
            padding: padding,
          ),
          data,
        );
      }
    });
  }

  for (final padding in CryptoVaultRsaSignaturePadding.values) {
    testWidgets('${padding.name} signature verifies in Dart', (_) async {
      final publicKey = await keyStore.generateKey(
        alias,
        options: CryptoVaultRsaKeyOptions(signaturePadding: padding),
      );
      final signature = await keyStore.sign(
        alias: alias,
        data: data,
        padding: padding,
      );

      expect(
        await software.verify(
          publicKey: publicKey,
          data: data,
          signature: signature,
          padding: padding,
        ),
        true,
      );
      expect(
        await keyStore.verify(
          alias: alias,
          data: utf8.encode('other'),
          signature: signature,
          padding: padding,
        ),
        false,
      );
    });
  }

  testWidgets('reports a missing key', (_) async {
    await keyStore.deleteKey(alias);
    expect(await keyStore.isKeyExist(alias), false);

    await expectLater(
      keyStore.getPublicKey(alias),
      throwsA(
        isA<CryptoVaultException>().having(
          (e) => e.code,
          'code',
          CryptoVaultErrorCode.keyNotFound,
        ),
      ),
    );
  });
}
