// Needs an Android device or emulator, or an iOS Simulator or iPhone:
// flutter test integration_test/aes_hardware_key_test.dart
//
// The hardware key class always needs a Secure Enclave on iOS. Some Simulators
// have none: there, generateKey throws algorithmNotSupported, and the tests that
// need a key stop early. Run the file on a real iPhone to check the full path.
import 'dart:convert';

import 'package:crypto_vault/crypto_vault.dart';
import 'package:flutter/foundation.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:integration_test/integration_test.dart';

void main() {
  IntegrationTestWidgetsFlutterBinding.ensureInitialized();

  final keyStore = CryptoVaultAesHardwareKey();
  const alias = 'crypto_vault.integration_test.aes';
  final plainText = Uint8List.fromList(utf8.encode('Plain Text AES'));
  final aad = Uint8List.fromList(utf8.encode('crypto_vault.test/v1/aes'));

  const options = CryptoVaultAesKeyOptions(
    android: CryptoVaultAesAndroidKeyOptions(
      hardwareLevel: CryptoVaultAndroidHardwareLevel.strongBox,
    ),
    ios: CryptoVaultAesIosKeyOptions(
      userAuthentication: CryptoVaultIosUserAuthentication.none,
      dataAccessibility:
          CryptoVaultIosDataAccessibility.whenUnlockedThisDeviceOnly,
    ),
  );

  // False when this device has no Secure Enclave. The test then stops early.
  Future<bool> generate() async {
    try {
      await keyStore.generateKey(alias, options: options);
      return true;
    } on CryptoVaultException catch (error) {
      expect(error.code, CryptoVaultErrorCode.algorithmNotSupported);
      expect(await keyStore.isKeyExist(alias), false);
      debugPrint('No Secure Enclave on this device: test stopped early');
      return false;
    }
  }

  Matcher throwsCode(CryptoVaultErrorCode code) => throwsA(
        isA<CryptoVaultException>().having((e) => e.code, 'code', code),
      );

  Future<Uint8List> seal() =>
      keyStore.encrypt(alias: alias, plainText: plainText, aad: aad);

  setUp(() => keyStore.deleteKey(alias));
  tearDown(() => keyStore.deleteKey(alias));

  testWidgets('round trip', (_) async {
    if (!await generate()) return;
    expect(await keyStore.isKeyExist(alias), true);

    final payload = await seal();
    expect(payload, hasLength(12 + plainText.length + 16));

    final decrypted = await keyStore.decrypt(
      alias: alias,
      payload: payload,
      aad: aad,
    );
    expect(decrypted, plainText);
  });

  testWidgets('an empty aad is accepted and bound', (_) async {
    if (!await generate()) return;
    final payload = await keyStore.encrypt(
      alias: alias,
      plainText: plainText,
      aad: Uint8List(0),
    );

    expect(
      await keyStore.decrypt(alias: alias, payload: payload, aad: Uint8List(0)),
      plainText,
    );
    await expectLater(
      keyStore.decrypt(alias: alias, payload: payload, aad: aad),
      throwsCode(CryptoVaultErrorCode.integrityCheckFailed),
    );
  });

  testWidgets('the same alias cannot be generated twice', (_) async {
    if (!await generate()) return;

    await expectLater(
      keyStore.generateKey(alias, options: options),
      throwsCode(CryptoVaultErrorCode.keyAlreadyExists),
    );
  });

  testWidgets('changed data fails the integrity check', (_) async {
    if (!await generate()) return;
    final payload = Uint8List.fromList(await seal());
    payload[13] ^= 1;

    await expectLater(
      keyStore.decrypt(alias: alias, payload: payload, aad: aad),
      throwsCode(CryptoVaultErrorCode.integrityCheckFailed),
    );
  });

  testWidgets('a short payload fails the integrity check', (_) async {
    if (!await generate()) return;

    await expectLater(
      keyStore.decrypt(alias: alias, payload: Uint8List(27), aad: aad),
      throwsCode(CryptoVaultErrorCode.integrityCheckFailed),
    );
  });

  testWidgets('a different aad fails the integrity check', (_) async {
    if (!await generate()) return;
    final payload = await seal();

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
    expect(await keyStore.isKeyExist(alias), false);

    await expectLater(seal(), throwsCode(CryptoVaultErrorCode.keyNotFound));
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
