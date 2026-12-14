// Needs an Android 13+ device or emulator:
// flutter test integration_test/x25519_keystore_test.dart
import 'dart:convert';

import 'package:crypto_vault/crypto_vault.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:integration_test/integration_test.dart';

void main() {
  IntegrationTestWidgetsFlutterBinding.ensureInitialized();

  final keyStore = CryptoVaultX25519KeyStore();
  final software = CryptoVaultX25519();
  const alias = 'crypto_vault.integration_test.x25519';
  final info = utf8.encode('crypto_vault/integration_test');

  tearDown(() => keyStore.deleteKey(alias));

  testWidgets('key store and Dart derive the same key', (_) async {
    final publicKey = await keyStore.generateKey(alias);
    expect(publicKey, hasLength(32));
    expect(await keyStore.getPublicKey(alias), publicKey);
    final peer = await software.generateKey();

    expect(
      await keyStore.deriveAesKey(
        alias: alias,
        peerPublicKey: peer.publicKeyBytes,
        info: info,
      ),
      await software.deriveAesKey(
        privateKey: peer.privateKeyBytes,
        peerPublicKey: publicKey,
        info: info,
      ),
    );
  });
}
