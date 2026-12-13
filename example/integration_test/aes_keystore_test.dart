// Needs an Android device or emulator:
// flutter test integration_test/aes_keystore_test.dart
import 'dart:convert';

import 'package:crypto_vault/crypto_vault.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:integration_test/integration_test.dart';

void main() {
  IntegrationTestWidgetsFlutterBinding.ensureInitialized();

  final keyStore = CryptoVaultAesKeyStore();
  const alias = 'crypto_vault.integration_test.aes';
  final plainText = utf8.encode('Plain Text AES');

  Matcher throwsCode(CryptoVaultErrorCode code) => throwsA(
        isA<CryptoVaultException>().having((e) => e.code, 'code', code),
      );

  tearDown(() => keyStore.deleteKey(alias));

  for (final mode in CryptoVaultAesMode.values) {
    testWidgets('${mode.name} round trip', (_) async {
      await keyStore.generateKey(
        alias,
        options: CryptoVaultAesKeyOptions(mode: mode),
      );
      expect(await keyStore.isKeyExist(alias), true);

      final encrypted = await keyStore.encrypt(
        alias: alias,
        plainText: plainText,
        mode: mode,
      );
      final decrypted = await keyStore.decrypt(
        alias: alias,
        encrypted: encrypted.encryptedBytes,
        iv: encrypted.ivBytes,
        mode: mode,
      );

      expect(decrypted, plainText);
    });
  }

  testWidgets('changed data fails the integrity check', (_) async {
    await keyStore.generateKey(alias);
    final encrypted = await keyStore.encrypt(
      alias: alias,
      plainText: plainText,
    );
    encrypted.encryptedBytes[0] ^= 1;

    await expectLater(
      keyStore.decrypt(
        alias: alias,
        encrypted: encrypted.encryptedBytes,
        iv: encrypted.ivBytes,
      ),
      throwsCode(CryptoVaultErrorCode.integrityCheckFailed),
    );
  });

  testWidgets('reports a missing key', (_) async {
    await keyStore.deleteKey(alias);
    expect(await keyStore.isKeyExist(alias), false);

    await expectLater(
      keyStore.encrypt(alias: alias, plainText: plainText),
      throwsCode(CryptoVaultErrorCode.keyNotFound),
    );
  });

  testWidgets('reports StrongBox support', (_) async {
    expect(
      await CryptoVaultKeyManager().isStrongBoxSupported(),
      isA<bool>(),
    );
  });
}
