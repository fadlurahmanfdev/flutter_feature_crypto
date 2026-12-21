// Needs an Android 12+ device or emulator, or an iPhone or Simulator:
// flutter test integration_test/p256_hardware_key_test.dart
//
// The hardware key class always needs secure hardware. Where there is none
// (a Simulator without a Secure Enclave, or an Android device without StrongBox),
// generateKey throws algorithmNotSupported or strongBoxNotSupported and the
// tests stop early. Run the file on a real device to check the full path.
import 'dart:convert';

import 'package:crypto_vault/crypto_vault.dart';
import 'package:flutter/foundation.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:integration_test/integration_test.dart';

void main() {
  IntegrationTestWidgetsFlutterBinding.ensureInitialized();

  final hardwareKey = CryptoVaultP256HardwareKey();
  final software = CryptoVaultP256();
  const alias = 'crypto_vault.integration_test.p256';
  final info = Uint8List.fromList(utf8.encode('crypto_vault/integration_test'));
  final salt = Uint8List.fromList(utf8.encode('crypto_vault/salt'));
  const options = CryptoVaultP256KeyOptions(
    android: CryptoVaultP256AndroidKeyOptions(
      hardwareLevel: CryptoVaultAndroidHardwareLevel.strongBox,
    ),
  );

  Matcher throwsCode(CryptoVaultErrorCode code) => throwsA(
        isA<CryptoVaultException>().having((e) => e.code, 'code', code),
      );

  // The public key, or null when this device cannot make the key.
  Future<Uint8List?> generate() async {
    try {
      return await hardwareKey.generateKey(alias, options: options);
    } on CryptoVaultException catch (error) {
      expect(
        error.code,
        anyOf(
          CryptoVaultErrorCode.algorithmNotSupported,
          CryptoVaultErrorCode.strongBoxNotSupported,
        ),
      );
      debugPrint('No hardware key on this device: test stopped early');
      return null;
    }
  }

  setUp(() => hardwareKey.deleteKey(alias));
  tearDown(() => hardwareKey.deleteKey(alias));

  testWidgets('hardware key and Dart derive the same key', (_) async {
    final publicKey = await generate();
    if (publicKey == null) return;
    expect(publicKey, hasLength(91));
    expect(await hardwareKey.getPublicKey(alias), publicKey);
    expect(await hardwareKey.isKeyExist(alias), true);
    final peer = await software.generateKey();

    final fromHardware = await hardwareKey.deriveAesKey(
      alias: alias,
      peerPublicKey: peer.publicKeyBytes,
      info: info,
      salt: salt,
    );

    expect(fromHardware, hasLength(32));
    expect(
      await software.deriveAesKey(
        privateKey: peer.privateKeyBytes,
        peerPublicKey: publicKey,
        info: info,
        salt: salt,
      ),
      fromHardware,
    );
  });

  testWidgets('failures', (_) async {
    await expectLater(
      hardwareKey.getPublicKey(alias),
      throwsCode(CryptoVaultErrorCode.keyNotFound),
    );
    await expectLater(
      hardwareKey.generateKey(
        alias,
        options: const CryptoVaultP256KeyOptions(
          android: CryptoVaultP256AndroidKeyOptions(
            hardwareLevel: CryptoVaultAndroidHardwareLevel.trustedEnvironment,
          ),
        ),
      ),
      throwsCode(CryptoVaultErrorCode.algorithmNotSupported),
    );
    final publicKey = await generate();
    if (publicKey == null) return;
    await expectLater(
      hardwareKey.generateKey(alias, options: options),
      throwsCode(CryptoVaultErrorCode.keyAlreadyExists),
    );
    await expectLater(
      hardwareKey.deriveAesKey(
        alias: alias,
        peerPublicKey: Uint8List(91),
        info: info,
        salt: salt,
      ),
      throwsCode(CryptoVaultErrorCode.invalidKey),
    );
  });
}
