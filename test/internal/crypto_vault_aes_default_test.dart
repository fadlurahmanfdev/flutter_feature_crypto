import 'dart:convert';
import 'dart:typed_data';

import 'package:crypto_vault/crypto_vault.dart';
import 'package:crypto_vault/src/internal/crypto_vault_aes_default.dart';
import 'package:flutter_test/flutter_test.dart';

import '../crypto_vault_test_helpers.dart';

void main() {
  final aes = CryptoVaultAesDefault();
  final plainText = Uint8List.fromList(utf8.encode('Plain Text AES'));
  final aad = Uint8List.fromList(utf8.encode('com.example.notes/v1/note/42'));
  const failedMessage = 'Failed to decrypt with AES';

  Matcher integrityFailure() => throwsA(
        isA<CryptoVaultException>()
            .having(
              (e) => e.code,
              'code',
              CryptoVaultErrorCode.integrityCheckFailed,
            )
            .having((e) => e.message, 'message', failedMessage),
      );

  group('generateKey', () {
    test('returns 32 bytes', () {
      expect(aes.generateKey(), hasLength(32));
    });

    test('returns a different key each time', () {
      expect(aes.generateKey(), isNot(aes.generateKey()));
    });
  });

  group('standard vector', () {
    // NIST GCM test case 16: AES-256, 96-bit IV, 60-byte text, 20-byte AAD.
    final key = hex(
      'feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308',
    );
    final nonce = hex('cafebabefacedbaddecaf888');
    final text = hex(
      'd9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72'
      '1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39',
    );
    final vectorAad = hex('feedfacedeadbeeffeedfacedeadbeefabaddad2');
    final expected = hex(
      'cafebabefacedbaddecaf888'
      '522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa'
      '8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662'
      '76fc6ece0f4e1768cddf8853bb2d551b',
    );

    test('encrypts to the known payload', () async {
      final payload = await aes.encryptWithNonce(
        key: key,
        plainText: text,
        aad: vectorAad,
        nonce: nonce,
      );
      expect(payload, expected);
    });

    test('decrypts the known payload', () async {
      expect(
        await aes.decrypt(key: key, payload: expected, aad: vectorAad),
        text,
      );
    });
  });

  group('round trip', () {
    test('returns nonce, cipher text and tag', () async {
      final key = aes.generateKey();
      final payload = await aes.encrypt(
        key: key,
        plainText: plainText,
        aad: aad,
      );
      expect(payload, hasLength(12 + plainText.length + 16));
      expect(
          await aes.decrypt(key: key, payload: payload, aad: aad), plainText);
    });

    test('works with empty plain text', () async {
      final key = aes.generateKey();
      final payload = await aes.encrypt(
        key: key,
        plainText: Uint8List(0),
        aad: aad,
      );
      expect(payload, hasLength(28));
      expect(
        await aes.decrypt(key: key, payload: payload, aad: aad),
        isEmpty,
      );
    });

    test('accepts an empty aad', () async {
      final key = aes.generateKey();
      final payload = await aes.encrypt(
        key: key,
        plainText: plainText,
        aad: Uint8List(0),
      );
      expect(
        await aes.decrypt(key: key, payload: payload, aad: Uint8List(0)),
        plainText,
      );
    });

    test('a second instance opens what the first one sealed', () async {
      final key = aes.generateKey();
      final payload =
          await aes.encrypt(key: key, plainText: plainText, aad: aad);
      expect(
        await CryptoVaultAesDefault()
            .decrypt(key: key, payload: payload, aad: aad),
        plainText,
      );
      final reply = await CryptoVaultAesDefault()
          .encrypt(key: key, plainText: plainText, aad: aad);
      expect(await aes.decrypt(key: key, payload: reply, aad: aad), plainText);
    });

    test('uses a new nonce for every encryption', () async {
      final key = aes.generateKey();
      final first = await aes.encrypt(key: key, plainText: plainText, aad: aad);
      final second =
          await aes.encrypt(key: key, plainText: plainText, aad: aad);
      expect(first.sublist(0, 12), isNot(second.sublist(0, 12)));
      expect(first, isNot(second));
    });

    test('accepts the largest message and rejects a bigger one', () async {
      final key = aes.generateKey();
      final payload = await aes.encrypt(
        key: key,
        plainText: Uint8List(16 * 1024 * 1024),
        aad: aad,
      );
      expect(payload, hasLength(16 * 1024 * 1024 + 28));
      await expectLater(
        aes.encrypt(
          key: key,
          plainText: Uint8List(16 * 1024 * 1024 + 1),
          aad: aad,
        ),
        throwsCode(CryptoVaultErrorCode.invalidArgument),
      );
    });
  });

  group('failures', () {
    late Uint8List key;
    late Uint8List payload;

    setUp(() async {
      key = aes.generateKey();
      payload = await aes.encrypt(key: key, plainText: plainText, aad: aad);
    });

    for (final entry in {
      'nonce': 5,
      'cipher text': 13,
      'tag': 27,
    }.entries) {
      test('changed ${entry.key} fails the integrity check', () async {
        payload[entry.value] ^= 1;
        await expectLater(
          aes.decrypt(key: key, payload: payload, aad: aad),
          integrityFailure(),
        );
      });
    }

    test('wrong key fails the integrity check', () async {
      await expectLater(
        aes.decrypt(key: aes.generateKey(), payload: payload, aad: aad),
        integrityFailure(),
      );
    });

    test('wrong aad fails the integrity check', () async {
      await expectLater(
        aes.decrypt(
          key: key,
          payload: payload,
          aad: Uint8List.fromList(utf8.encode('other/v1/flow')),
        ),
        integrityFailure(),
      );
    });

    test('short and empty payloads fail the integrity check', () async {
      for (final length in [0, 1, 27]) {
        await expectLater(
          aes.decrypt(key: key, payload: Uint8List(length), aad: aad),
          integrityFailure(),
        );
      }
    });

    test('truncated payload fails the integrity check', () async {
      await expectLater(
        aes.decrypt(
          key: key,
          payload: payload.sublist(0, payload.length - 1),
          aad: aad,
        ),
        integrityFailure(),
      );
    });

    test('rejects a key that is not 32 bytes', () async {
      for (final length in [0, 16, 24, 31, 33]) {
        await expectLater(
          aes.encrypt(key: Uint8List(length), plainText: plainText, aad: aad),
          throwsCode(CryptoVaultErrorCode.invalidKey),
        );
        await expectLater(
          aes.decrypt(key: Uint8List(length), payload: payload, aad: aad),
          throwsCode(CryptoVaultErrorCode.invalidKey),
        );
      }
    });

    test('a payload longer than one message can hold fails the same way',
        () async {
      await expectLater(
        aes.decrypt(
          key: key,
          payload: Uint8List(16 * 1024 * 1024 + 29),
          aad: aad,
        ),
        integrityFailure(),
      );
    });

    test('an aad that was empty at encryption does not open with another',
        () async {
      final bare = await aes.encrypt(
        key: key,
        plainText: plainText,
        aad: Uint8List(0),
      );
      await expectLater(
        aes.decrypt(key: key, payload: bare, aad: aad),
        integrityFailure(),
      );
    });
  });
}
