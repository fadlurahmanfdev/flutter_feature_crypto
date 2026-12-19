// Needs an Android device or emulator, or an iPhone (the iOS Simulator has no
// Secure Enclave):
// flutter test integration_test/aes_keystore_test.dart
import 'dart:convert';

import 'package:crypto_vault/crypto_vault.dart';
import 'package:flutter/foundation.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:integration_test/integration_test.dart';

void main() {
  IntegrationTestWidgetsFlutterBinding.ensureInitialized();

  final keyStore = CryptoVaultAesKeyStore();
  const alias = 'crypto_vault.integration_test.aes';
  final plainText = Uint8List.fromList(utf8.encode('Plain Text AES'));
  final aad = Uint8List.fromList(utf8.encode('crypto_vault.test/v1/aes'));

  Matcher throwsCode(CryptoVaultErrorCode code) => throwsA(
        isA<CryptoVaultException>().having((e) => e.code, 'code', code),
      );

  tearDown(() => keyStore.deleteKey(alias));

  testWidgets('round trip', (_) async {
    await keyStore.generateKey(alias);
    expect(await keyStore.isKeyExist(alias), true);

    final payload = await keyStore.encrypt(
      alias: alias,
      plainText: plainText,
      aad: aad,
    );
    expect(payload[0], 1);
    expect(payload, hasLength(1 + 12 + plainText.length + 16));

    final decrypted = await keyStore.decrypt(
      alias: alias,
      payload: payload,
      aad: aad,
    );
    expect(decrypted, plainText);
  });

  testWidgets('the same alias cannot be generated twice', (_) async {
    await keyStore.generateKey(alias);

    await expectLater(
      keyStore.generateKey(alias),
      throwsCode(CryptoVaultErrorCode.keyAlreadyExists),
    );
  });

  testWidgets('changed data fails the integrity check', (_) async {
    await keyStore.generateKey(alias);
    final payload = await keyStore.encrypt(
      alias: alias,
      plainText: plainText,
      aad: aad,
    );
    payload[13] ^= 1;

    await expectLater(
      keyStore.decrypt(alias: alias, payload: payload, aad: aad),
      throwsCode(CryptoVaultErrorCode.integrityCheckFailed),
    );
  });

  testWidgets('a different aad fails the integrity check', (_) async {
    await keyStore.generateKey(alias);
    final payload = await keyStore.encrypt(
      alias: alias,
      plainText: plainText,
      aad: aad,
    );

    await expectLater(
      keyStore.decrypt(
        alias: alias,
        payload: payload,
        aad: Uint8List.fromList(utf8.encode('other/v1/flow')),
      ),
      throwsCode(CryptoVaultErrorCode.integrityCheckFailed),
    );
  });

  testWidgets('reports a missing key', (_) async {
    await keyStore.deleteKey(alias);
    expect(await keyStore.isKeyExist(alias), false);

    await expectLater(
      keyStore.encrypt(alias: alias, plainText: plainText, aad: aad),
      throwsCode(CryptoVaultErrorCode.keyNotFound),
    );
  });

  testWidgets(
    'reports StrongBox support',
    (_) async {
      expect(
        await CryptoVaultKeyManager().isStrongBoxSupported(),
        isA<bool>(),
      );
    },
    skip: defaultTargetPlatform != TargetPlatform.android,
  );
}
