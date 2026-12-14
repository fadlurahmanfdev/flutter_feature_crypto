// X-Wing needs Android 17, or 12+ with SDK extension 22; it is skipped elsewhere.
// flutter test integration_test/hpke_xwing_test.dart
import 'dart:convert';

import 'package:crypto_vault/crypto_vault.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:integration_test/integration_test.dart';

void main() {
  IntegrationTestWidgetsFlutterBinding.ensureInitialized();

  final hpke = CryptoVaultHpke();
  const suite = CryptoVaultHpkeSuite.xWing;
  final data = utf8.encode('Plain Text X-Wing');

  testWidgets('X-Wing round trip', (_) async {
    if (!await hpke.isSupported(suite)) {
      markTestSkipped('X-Wing is not supported on this device');
      return;
    }
    final recipient = await hpke.generateKey(suite: suite);
    expect(recipient.publicKeyBytes, hasLength(1216));

    final encrypted = await hpke.encrypt(
      recipientPublicKey: recipient.publicKeyBytes,
      plainText: data,
      info: data,
      suite: suite,
    );
    expect(
      await hpke.decrypt(
        recipientKeyPair: recipient,
        encrypted: encrypted,
        info: data,
        suite: suite,
      ),
      data,
    );
  });
}
