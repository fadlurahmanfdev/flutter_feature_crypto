// Needs an Android 12+ device or emulator:
// flutter test integration_test/ec_keystore_test.dart
import 'dart:convert';

import 'package:crypto_vault/crypto_vault.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:integration_test/integration_test.dart';

void main() {
  IntegrationTestWidgetsFlutterBinding.ensureInitialized();

  final keyStore = CryptoVaultEcKeyStore();
  final software = CryptoVaultEc();
  const alias = 'crypto_vault.integration_test.ec';
  final data = utf8.encode('Plain Text EC');

  tearDown(() => keyStore.deleteKey(alias));

  testWidgets('signature verifies in Dart and in the key store', (_) async {
    final publicKey = await keyStore.generateKey(alias);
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
  });

  testWidgets('key store and Dart derive the same key', (_) async {
    final publicKey = await keyStore.generateKey(alias);
    final peer = await software.generateKey();

    expect(
      await keyStore.deriveAesKey(
        alias: alias,
        peerPublicKey: peer.publicKeyBytes,
        info: data,
      ),
      await software.deriveAesKey(
        privateKey: peer.privateKeyBytes,
        peerPublicKey: publicKey,
        info: data,
      ),
    );
  });
}
