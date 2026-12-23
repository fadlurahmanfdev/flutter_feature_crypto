// Needs an Android device or emulator:
// flutter test integration_test/rsa_keystore_test.dart
import 'dart:convert';

import 'package:crypto_vault/crypto_vault.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:integration_test/integration_test.dart';

void main() {
  IntegrationTestWidgetsFlutterBinding.ensureInitialized();

  final keyStore = CryptoVaultRsaKeyStore();
  final oaep = CryptoVaultRsaOaep();
  final pss = CryptoVaultRsaPss();
  const alias = 'crypto_vault.integration_test.rsa';
  final data = utf8.encode('Plain Text RSA');

  tearDown(() => keyStore.deleteKey(alias));

  testWidgets('decrypts OAEP data made in Dart', (_) async {
    final publicKey = await keyStore.generateKey(alias);
    final fromSoftware =
        await oaep.encrypt(publicKey: publicKey, plainText: data);
    final fromKeyStore = await keyStore.encrypt(alias: alias, plainText: data);

    for (final encrypted in [fromSoftware, fromKeyStore]) {
      expect(
        await keyStore.decrypt(alias: alias, encrypted: encrypted),
        data,
      );
    }
  });

  testWidgets('PSS signature verifies in Dart', (_) async {
    final publicKey = await keyStore.generateKey(alias);
    final signature = await keyStore.sign(alias: alias, data: data);

    expect(
      await pss.verify(
        publicKey: publicKey,
        data: data,
        signature: signature,
      ),
      true,
    );
    expect(
      await keyStore.verify(
        alias: alias,
        data: utf8.encode('other'),
        signature: signature,
      ),
      false,
    );
  });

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
