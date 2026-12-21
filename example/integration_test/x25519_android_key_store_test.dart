// Needs an Android 13+ device or emulator:
// flutter test integration_test/x25519_android_key_store_test.dart
//
// On iOS the class does not exist in the Swift library, so every call throws
// algorithmNotSupported, and the test checks that.
import 'dart:convert';
import 'dart:io' show Platform;

import 'package:crypto_vault/crypto_vault.dart';
import 'package:flutter/foundation.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:integration_test/integration_test.dart';

void main() {
  IntegrationTestWidgetsFlutterBinding.ensureInitialized();

  final keyStore = CryptoVaultX25519AndroidKeyStore();
  final software = CryptoVaultX25519();
  const alias = 'crypto_vault.integration_test.x25519';
  final info = Uint8List.fromList(utf8.encode('crypto_vault/integration_test'));
  final salt = Uint8List.fromList(utf8.encode('crypto_vault/salt'));

  Matcher throwsCode(CryptoVaultErrorCode code) => throwsA(
        isA<CryptoVaultException>().having((e) => e.code, 'code', code),
      );

  tearDown(() async {
    if (Platform.isAndroid) await keyStore.deleteKey(alias);
  });

  testWidgets('key store and Dart derive the same key', (_) async {
    if (!Platform.isAndroid) {
      await expectLater(
        keyStore.generateKey(alias),
        throwsCode(CryptoVaultErrorCode.algorithmNotSupported),
      );
      return;
    }
    final publicKey = await keyStore.generateKey(alias);
    expect(publicKey, hasLength(32));
    expect(await keyStore.getPublicKey(alias), publicKey);
    final peer = await software.generateKey();

    expect(
      await keyStore.deriveAesKey(
        alias: alias,
        peerPublicKey: peer.publicKeyBytes,
        info: info,
        salt: salt,
      ),
      await software.deriveAesKey(
        privateKey: peer.privateKeyBytes,
        peerPublicKey: publicKey,
        info: info,
        salt: salt,
      ),
    );
    await expectLater(
      keyStore.generateKey(alias),
      throwsCode(CryptoVaultErrorCode.keyAlreadyExists),
    );
  });
}
