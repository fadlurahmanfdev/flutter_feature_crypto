// Needs an Android 13+ device or emulator:
// flutter test integration_test/ed25519_keystore_test.dart
import 'dart:convert';

import 'package:crypto_vault/crypto_vault.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:integration_test/integration_test.dart';

void main() {
  IntegrationTestWidgetsFlutterBinding.ensureInitialized();

  final keyStore = CryptoVaultEd25519KeyStore();
  final software = CryptoVaultEd25519();
  const alias = 'crypto_vault.integration_test.ed25519';
  final data = utf8.encode('Plain Text Ed25519');

  tearDown(() => keyStore.deleteKey(alias));

  testWidgets('signature verifies in Dart and in the key store', (_) async {
    final publicKey = await keyStore.generateKey(alias);
    expect(publicKey, hasLength(32));
    expect(await keyStore.getPublicKey(alias), publicKey);

    final signature = await keyStore.sign(alias: alias, data: data);

    expect(
      await software.verify(
        publicKey: publicKey,
        data: data,
        signature: signature,
      ),
      true,
    );
    expect(
      await keyStore.verify(alias: alias, data: data, signature: signature),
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
