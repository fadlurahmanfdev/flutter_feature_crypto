// Needs an Android device or emulator, or an iPhone with a Secure Enclave:
// flutter test integration_test/aes_hardware_key_test.dart
//
// The iOS Simulator has no Secure Enclave. There generateKey throws
// algorithmNotSupported, and the test passes without a key.
import 'dart:typed_data';

import 'package:crypto_vault/crypto_vault.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:integration_test/integration_test.dart';

void main() {
  IntegrationTestWidgetsFlutterBinding.ensureInitialized();

  final keyStore = CryptoVaultAesHardwareKey();
  const identifier = 'crypto_vault.integration_test.aes';
  const options = CryptoVaultAesKeyOptions(
    android: CryptoVaultAesAndroidKeyOptions(
      hardwareLevel: CryptoVaultAndroidHardwareLevel.trustedEnvironment,
    ),
  );
  final plainText = Uint8List.fromList([1, 2, 3]);
  final aad = Uint8List.fromList([4, 5]);

  Matcher throwsCode(CryptoVaultErrorCode code) => throwsA(
        isA<CryptoVaultException>().having((e) => e.code, 'code', code),
      );

  testWidgets('generateKey, encrypt, decrypt, and a second generateKey fails',
      (_) async {
    try {
      await keyStore.generateKey(identifier, options: options);
    } on CryptoVaultException catch (error) {
      // A key from an earlier run is the other accepted result.
      expect(
        error.code,
        anyOf(
          CryptoVaultErrorCode.algorithmNotSupported,
          CryptoVaultErrorCode.keyAlreadyExists,
        ),
      );
      if (error.code == CryptoVaultErrorCode.algorithmNotSupported) return;
    }

    // nonce (12) + cipher text (3) + tag (16)
    final encrypted = await keyStore.encrypt(
        identifier: identifier, plainText: plainText, aad: aad);
    expect(encrypted.length, 12 + plainText.length + 16);
    expect(
      await keyStore.decrypt(
        identifier: identifier,
        payload: encrypted,
        aad: aad,
      ),
      plainText,
    );
    await expectLater(
      keyStore.decrypt(
        identifier: identifier,
        payload: encrypted,
        aad: Uint8List.fromList([6]),
      ),
      throwsCode(CryptoVaultErrorCode.integrityCheckFailed),
    );

    await expectLater(
      keyStore.generateKey(identifier, options: options),
      throwsCode(CryptoVaultErrorCode.keyAlreadyExists),
    );
  });

  testWidgets('encrypt and decrypt with an unknown identifier fail', (_) async {
    await expectLater(
      keyStore.encrypt(
        identifier: 'crypto_vault.integration_test.missing',
        plainText: plainText,
        aad: aad,
      ),
      throwsCode(CryptoVaultErrorCode.keyNotFound),
    );
    await expectLater(
      keyStore.decrypt(
        identifier: 'crypto_vault.integration_test.missing',
        payload: plainText,
        aad: aad,
      ),
      throwsCode(CryptoVaultErrorCode.keyNotFound),
    );
  });
}
