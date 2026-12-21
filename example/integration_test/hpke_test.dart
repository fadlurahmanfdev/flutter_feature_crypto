// HPKE runs in the native libraries, so these tests need a device or a simulator.
// X25519 needs Android, or iOS 17 and later. X-Wing needs Android 17, or 12+ with
// SDK extension 22, and is skipped elsewhere.
// flutter test integration_test/hpke_test.dart
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:crypto_vault/crypto_vault.dart';
import 'package:example/data/dto/model/example_log.dart';
import 'package:example/domain/runner/hpke_runner.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:integration_test/integration_test.dart';

Uint8List hex(String value) => Uint8List.fromList(List.generate(
      value.length ~/ 2,
      (i) => int.parse(value.substring(i * 2, i * 2 + 2), radix: 16),
    ));

// Rejected as a recipient public key (test/vectors/hpke-v1.json).
final rejectedKeys = {
  'empty': '',
  '31 bytes': 'de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b',
  'all zero':
      '0000000000000000000000000000000000000000000000000000000000000000',
  'order 1':
      '0100000000000000000000000000000000000000000000000000000000000000',
};

Matcher throwsCode(CryptoVaultErrorCode code) => throwsA(
      isA<CryptoVaultException>().having((e) => e.code, 'code', code),
    );

void main() {
  IntegrationTestWidgetsFlutterBinding.ensureInitialized();

  final hpke = CryptoVaultHpke();
  final info = Uint8List.fromList(utf8.encode('crypto_vault.example/v1/test'));
  final plainText = Uint8List.fromList(utf8.encode('Plain Text HPKE'));

  Future<Uint8List> seal(
    CryptoVaultHpkeKeyPair pair,
    CryptoVaultHpkeSuite suite, [
    Uint8List? withInfo,
  ]) =>
      hpke.encrypt(
        recipientPublicKey: pair.publicKeyBytes,
        plainText: plainText,
        info: withInfo ?? info,
        suite: suite,
      );

  for (final suite in CryptoVaultHpkeSuite.values) {
    group(suite.name, () {
      testWidgets('round trip, with a new pair for each message', (_) async {
        if (!await hpke.isSupported(suite)) {
          return markTestSkipped('not supported');
        }
        for (var i = 0; i < 2; i++) {
          final pair = await hpke.generateKey(suite: suite);
          final encrypted = await seal(pair, suite);
          expect(
            await hpke.decrypt(keyPair: pair, encrypted: encrypted, info: info),
            plainText,
          );
          await pair.dispose();
        }
      });

      testWidgets('an empty info works', (_) async {
        if (!await hpke.isSupported(suite)) {
          return markTestSkipped('not supported');
        }
        final pair = await hpke.generateKey(suite: suite);
        final encrypted = await seal(pair, suite, Uint8List(0));
        expect(
          await hpke.decrypt(
            keyPair: pair,
            encrypted: encrypted,
            info: Uint8List(0),
          ),
          plainText,
        );
        await pair.dispose();
      });

      testWidgets('fails for another info', (_) async {
        if (!await hpke.isSupported(suite)) {
          return markTestSkipped('not supported');
        }
        final pair = await hpke.generateKey(suite: suite);
        await expectLater(
          hpke.decrypt(
            keyPair: pair,
            encrypted: await seal(pair, suite),
            info: Uint8List.fromList([...info, 1]),
          ),
          throwsCode(CryptoVaultErrorCode.integrityCheckFailed),
        );
      });

      testWidgets('fails for a changed byte', (_) async {
        if (!await hpke.isSupported(suite)) {
          return markTestSkipped('not supported');
        }
        final pair = await hpke.generateKey(suite: suite);
        final encrypted = Uint8List.fromList(await seal(pair, suite));
        encrypted[encrypted.length - 1] ^= 1;
        await expectLater(
          hpke.decrypt(keyPair: pair, encrypted: encrypted, info: info),
          throwsCode(CryptoVaultErrorCode.integrityCheckFailed),
        );
      });

      testWidgets('fails for a short input', (_) async {
        if (!await hpke.isSupported(suite)) {
          return markTestSkipped('not supported');
        }
        final pair = await hpke.generateKey(suite: suite);
        await expectLater(
          hpke.decrypt(keyPair: pair, encrypted: Uint8List(10), info: info),
          throwsCode(CryptoVaultErrorCode.integrityCheckFailed),
        );
      });

      testWidgets('another key pair cannot open the payload', (_) async {
        if (!await hpke.isSupported(suite)) {
          return markTestSkipped('not supported');
        }
        final recipient = await hpke.generateKey(suite: suite);
        final other = await hpke.generateKey(suite: suite);
        await expectLater(
          hpke.decrypt(
            keyPair: other,
            encrypted: await seal(recipient, suite),
            info: info,
          ),
          throwsCode(CryptoVaultErrorCode.integrityCheckFailed),
        );
      });

      testWidgets('a disposed pair cannot open', (_) async {
        if (!await hpke.isSupported(suite)) {
          return markTestSkipped('not supported');
        }
        final pair = await hpke.generateKey(suite: suite);
        final encrypted = await seal(pair, suite);
        await pair.dispose();
        await expectLater(
          hpke.decrypt(keyPair: pair, encrypted: encrypted, info: info),
          throwsA(isA<CryptoVaultException>()),
        );
      });
    });
  }

  group('x25519', () {
    testWidgets('sizes: 32-byte key, 48 bytes added', (_) async {
      if (!await hpke.isSupported(CryptoVaultHpkeSuite.x25519)) {
        return markTestSkipped('not supported');
      }
      final pair = await hpke.generateKey();
      expect(pair.publicKeyBytes, hasLength(32));
      expect(
        await seal(pair, CryptoVaultHpkeSuite.x25519),
        hasLength(plainText.length + 48),
      );
      await pair.dispose();
    });

    testWidgets('refuses a bad recipient public key', (_) async {
      if (!await hpke.isSupported(CryptoVaultHpkeSuite.x25519)) {
        return markTestSkipped('not supported');
      }
      for (final entry in rejectedKeys.entries) {
        await expectLater(
          hpke.encrypt(
            recipientPublicKey: hex(entry.value),
            plainText: plainText,
            info: info,
          ),
          throwsA(isA<CryptoVaultException>()),
          reason: entry.key,
        );
      }
    });

    testWidgets('a pair opens once on iOS', (_) async {
      if (!Platform.isIOS || !await hpke.isSupported(CryptoVaultHpkeSuite.x25519)) {
        return markTestSkipped('iOS 17 or later only');
      }
      final pair = await hpke.generateKey();
      final encrypted = await seal(pair, CryptoVaultHpkeSuite.x25519);
      await hpke.decrypt(keyPair: pair, encrypted: encrypted, info: info);
      await expectLater(
        hpke.decrypt(keyPair: pair, encrypted: encrypted, info: info),
        throwsCode(CryptoVaultErrorCode.keyNotFound),
      );
    });
  });

  group('xWing', () {
    testWidgets('sizes: 1216-byte key, 1136 bytes added', (_) async {
      if (!await hpke.isSupported(CryptoVaultHpkeSuite.xWing)) {
        return markTestSkipped('not supported');
      }
      final pair = await hpke.generateKey(suite: CryptoVaultHpkeSuite.xWing);
      expect(pair.publicKeyBytes, hasLength(1216));
      expect(
        await seal(pair, CryptoVaultHpkeSuite.xWing),
        hasLength(plainText.length + 1136),
      );
      await pair.dispose();
    });

    testWidgets('is refused on iOS', (_) async {
      if (!Platform.isIOS) return markTestSkipped('iOS only');
      expect(await hpke.isSupported(CryptoVaultHpkeSuite.xWing), isFalse);
      await expectLater(
        hpke.generateKey(suite: CryptoVaultHpkeSuite.xWing),
        throwsCode(CryptoVaultErrorCode.algorithmNotSupported),
      );
    });
  });

  group('example runner', () {
    testWidgets('x25519 follows the contract', (_) async {
      if (!await hpke.isSupported(CryptoVaultHpkeSuite.x25519)) {
        return markTestSkipped('not supported');
      }
      final out = ExampleLog('test');
      await hpkeX25519Runner(out);
      expect(out.valueOf('Flow: opened'), 'Passw0rd!');
      expect(out.valueOf('Best practice: recipient received'), 'Passw0rd!');
      for (final refused in [
        'Best practice: replay accepted',
        'Best practice: message opens in another flow',
        'Best practice: message opens for another identifier',
        'Best practice: expired challenge accepted',
      ]) {
        expect(out.valueOf(refused), 'false', reason: refused);
      }
    });
  });
}
