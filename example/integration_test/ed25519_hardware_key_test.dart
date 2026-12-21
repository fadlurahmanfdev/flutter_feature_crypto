// Needs an Android 13+ device or emulator, or an iPhone or Simulator:
// flutter test integration_test/ed25519_hardware_key_test.dart
//
// On iOS the hardware key class always needs a Secure Enclave. Some Simulators
// have none: there, generateKey throws algorithmNotSupported and the tests that
// need a key stop early. Run the file on a real iPhone to check the full path.
// Android below 13 also throws algorithmNotSupported, with the same early stop.
import 'dart:convert';

import 'package:crypto_vault/crypto_vault.dart';
import 'package:flutter/foundation.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:integration_test/integration_test.dart';

void main() {
  IntegrationTestWidgetsFlutterBinding.ensureInitialized();

  final hardwareKey = CryptoVaultEd25519HardwareKey();
  final software = CryptoVaultEd25519();
  const alias = 'crypto_vault.integration_test.ed25519';
  final data = Uint8List.fromList(utf8.encode('Plain Text Ed25519'));

  Matcher throwsCode(CryptoVaultErrorCode code) => throwsA(
        isA<CryptoVaultException>().having((e) => e.code, 'code', code),
      );

  // The public key, or null when this device cannot make the key. The test then
  // stops early.
  Future<Uint8List?> generate() async {
    try {
      return await hardwareKey.generateKey(alias);
    } on CryptoVaultException catch (error) {
      expect(error.code, CryptoVaultErrorCode.algorithmNotSupported);
      expect(await hardwareKey.isKeyExist(alias), false);
      debugPrint('No hardware key on this device: test stopped early');
      return null;
    }
  }

  setUp(() => hardwareKey.deleteKey(alias));
  tearDown(() => hardwareKey.deleteKey(alias));

  testWidgets('a signature verifies in Dart', (_) async {
    final publicKey = await generate();
    if (publicKey == null) return;
    expect(publicKey, hasLength(32));
    expect(await hardwareKey.getPublicKey(alias), publicKey);
    expect(await hardwareKey.isKeyExist(alias), true);

    final signature = await hardwareKey.sign(alias: alias, data: data);

    expect(signature, hasLength(64));
    expect(
      await software.verify(
        publicKey: publicKey,
        data: data,
        signature: signature,
      ),
      true,
    );
    expect(
      await software.verify(
        publicKey: publicKey,
        data: Uint8List.fromList(utf8.encode('other')),
        signature: signature,
      ),
      false,
    );
  });

  testWidgets('the same alias cannot be generated twice', (_) async {
    if (await generate() == null) return;

    await expectLater(
      hardwareKey.generateKey(alias),
      throwsCode(CryptoVaultErrorCode.keyAlreadyExists),
    );
  });

  testWidgets('reports a missing key', (_) async {
    expect(await hardwareKey.isKeyExist(alias), false);

    await expectLater(
      hardwareKey.getPublicKey(alias),
      throwsCode(CryptoVaultErrorCode.keyNotFound),
    );
    await expectLater(
      hardwareKey.sign(alias: alias, data: data),
      throwsCode(CryptoVaultErrorCode.keyNotFound),
    );
  });

  testWidgets('a deleted key is gone', (_) async {
    if (await generate() == null) return;

    await hardwareKey.deleteKey(alias);

    expect(await hardwareKey.isKeyExist(alias), false);
  });

  testWidgets(
    'Android signs at most 16 KiB',
    (_) async {
      if (await generate() == null) return;

      await expectLater(
        hardwareKey.sign(alias: alias, data: Uint8List(16 * 1024 + 1)),
        throwsCode(CryptoVaultErrorCode.invalidArgument),
      );
    },
    skip: defaultTargetPlatform != TargetPlatform.android,
  );
}
