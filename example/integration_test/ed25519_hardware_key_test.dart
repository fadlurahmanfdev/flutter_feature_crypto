// Needs an Android 13+ device or emulator, or an iPhone with a Secure Enclave:
// flutter test integration_test/ed25519_hardware_key_test.dart
//
// The iOS Simulator has no Secure Enclave, and Android below 13 has no key
// either. There generateKey throws algorithmNotSupported, and the test passes
// without a key.
import 'dart:convert';
import 'dart:typed_data';

import 'package:crypto_vault/crypto_vault.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:integration_test/integration_test.dart';

void main() {
  IntegrationTestWidgetsFlutterBinding.ensureInitialized();

  final hardwareKey = CryptoVaultEd25519HardwareKey();
  const identifier = 'crypto_vault.integration_test.ed25519';
  final data = Uint8List.fromList(utf8.encode('Plain Text Ed25519'));

  Matcher throwsCode(CryptoVaultErrorCode code) => throwsA(
        isA<CryptoVaultException>().having((e) => e.code, 'code', code),
      );

  testWidgets('a signature verifies in Dart, and a second generateKey fails',
      (_) async {
    Uint8List? publicKey;
    try {
      publicKey = await hardwareKey.generateKey(identifier);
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

    final signature =
        await hardwareKey.sign(identifier: identifier, data: data);
    expect(signature, hasLength(64));
    if (publicKey != null) {
      expect(publicKey, hasLength(32));
      expect(
        await CryptoVaultEd25519().verify(
          publicKey: publicKey,
          data: data,
          signature: signature,
        ),
        true,
      );
    }

    await expectLater(
      hardwareKey.generateKey(identifier),
      throwsCode(CryptoVaultErrorCode.keyAlreadyExists),
    );
  });

  testWidgets('sign with an unknown identifier fails', (_) async {
    await expectLater(
      hardwareKey.sign(
        identifier: 'crypto_vault.integration_test.missing',
        data: data,
      ),
      throwsCode(CryptoVaultErrorCode.keyNotFound),
    );
  });
}
