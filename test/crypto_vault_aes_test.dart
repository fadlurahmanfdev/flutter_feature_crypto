import 'dart:convert';
import 'dart:typed_data';

import 'package:crypto_vault/crypto_vault.dart';
import 'package:encrypt/encrypt.dart' as legacy;
import 'package:flutter_test/flutter_test.dart';

Uint8List hex(String value) => Uint8List.fromList(
      List.generate(
        value.length ~/ 2,
        (i) => int.parse(value.substring(i * 2, i * 2 + 2), radix: 16),
      ),
    );

Matcher throwsCode(CryptoVaultErrorCode code) => throwsA(
      isA<CryptoVaultException>().having((e) => e.code, 'code', code),
    );

void main() {
  final aes = CryptoVaultAes();
  final plainText = Uint8List.fromList(utf8.encode('Plain Text AES'));

  group('generateKey', () {
    test('returns 32 bytes by default and 16 for 128 bits', () {
      expect(aes.generateKey(), hasLength(32));
      expect(aes.generateKey(keySize: 128), hasLength(16));
    });

    test('returns a different key each time', () {
      expect(aes.generateKey(), isNot(aes.generateKey()));
    });

    test('rejects other sizes', () {
      expect(
        () => aes.generateKey(keySize: 192),
        throwsCode(CryptoVaultErrorCode.invalidKeySize),
      );
    });
  });

  group('standard vectors', () {
    test('GCM 256, NIST test case 14', () async {
      final decrypted = await aes.decrypt(
        key: Uint8List(32),
        iv: Uint8List(12),
        encrypted: hex(
          'cea7403d4d606b6e074ec5d3baf39d18'
          'd0d1c8a799996bf0265b98b5d48ab919',
        ),
      );
      expect(decrypted, Uint8List(16));
    });

    test('GCM 128, NIST test case 1 (empty plaintext)', () async {
      final decrypted = await aes.decrypt(
        key: Uint8List(16),
        iv: Uint8List(12),
        encrypted: hex('58e2fccefa7e3061367f1d57a4e7455a'),
      );
      expect(decrypted, isEmpty);
    });

    // First block from NIST SP 800-38A F.2, padding block from openssl.
    final cbcVectors = {
      '2b7e151628aed2a6abf7158809cf4f3c': '7649abac8119b246cee98e9b12e9197d'
          '8964e0b149c10b7b682e6e39aaeb731c',
      '603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4':
          'f58c4c04d6e5f1ba779eabfb5f7bfbd6485a5c81519cf378fa36d42b8547edc0',
    };
    cbcVectors.forEach((key, encrypted) {
      test('CBC ${key.length * 4}', () async {
        final decrypted = await aes.decrypt(
          key: hex(key),
          iv: hex('000102030405060708090a0b0c0d0e0f'),
          encrypted: hex(encrypted),
          mode: CryptoVaultAesMode.cbc,
        );
        expect(decrypted, hex('6bc1bee22e409f96e93d7e117393172a'));
      });
    });
  });

  group('round trip', () {
    for (final mode in CryptoVaultAesMode.values) {
      for (final keySize in [128, 256]) {
        test('${mode.name} $keySize', () async {
          final key = aes.generateKey(keySize: keySize);
          final result = await aes.encrypt(
            key: key,
            plainText: plainText,
            mode: mode,
          );
          final isGcm = mode == CryptoVaultAesMode.gcm;
          expect(result.ivBytes, hasLength(isGcm ? 12 : 16));
          expect(
            result.encryptedBytes,
            hasLength(isGcm ? plainText.length + 16 : 16),
          );

          final decrypted = await aes.decrypt(
            key: key,
            encrypted: result.encryptedBytes,
            iv: result.ivBytes,
            mode: mode,
          );
          expect(decrypted, plainText);
        });
      }
    }

    test('uses a new IV for every encryption', () async {
      final key = aes.generateKey();
      final first = await aes.encrypt(key: key, plainText: plainText);
      final second = await aes.encrypt(key: key, plainText: plainText);
      expect(first.ivBytes, isNot(second.ivBytes));
      expect(first.encryptedBytes, isNot(second.encryptedBytes));
    });
  });

  group('failures', () {
    test('changed GCM data fails the integrity check', () async {
      final key = aes.generateKey();
      final result = await aes.encrypt(key: key, plainText: plainText);
      result.encryptedBytes[0] ^= 1;

      await expectLater(
        aes.decrypt(
          key: key,
          encrypted: result.encryptedBytes,
          iv: result.ivBytes,
        ),
        throwsCode(CryptoVaultErrorCode.integrityCheckFailed),
      );
    });

    test('wrong GCM key fails the integrity check', () async {
      final result = await aes.encrypt(
        key: aes.generateKey(),
        plainText: plainText,
      );

      await expectLater(
        aes.decrypt(
          key: aes.generateKey(),
          encrypted: result.encryptedBytes,
          iv: result.ivBytes,
        ),
        throwsCode(CryptoVaultErrorCode.integrityCheckFailed),
      );
    });

    test('rejects a key that is not 16 or 32 bytes', () async {
      for (final length in [0, 24, 31]) {
        await expectLater(
          aes.encrypt(key: Uint8List(length), plainText: plainText),
          throwsCode(CryptoVaultErrorCode.invalidKey),
        );
      }
    });

    test('rejects a wrong IV length', () async {
      await expectLater(
        aes.decrypt(
          key: aes.generateKey(),
          encrypted: Uint8List(32),
          iv: Uint8List(16),
        ),
        throwsCode(CryptoVaultErrorCode.invalidArgument),
      );
    });

    test('rejects truncated data', () async {
      await expectLater(
        aes.decrypt(
          key: aes.generateKey(),
          encrypted: Uint8List(15),
          iv: Uint8List(12),
        ),
        throwsCode(CryptoVaultErrorCode.invalidArgument),
      );
      await expectLater(
        aes.decrypt(
          key: aes.generateKey(),
          encrypted: Uint8List(17),
          iv: Uint8List(16),
          mode: CryptoVaultAesMode.cbc,
        ),
        throwsCode(CryptoVaultErrorCode.invalidArgument),
      );
    });
  });

  // The migration path described in the README.
  test('reads CBC data written by 0.x', () async {
    const oldKey = 'AaBbCcDdEeFfGgHhIiJjKkLlMmNnOoPp';
    const oldIv = 'QqRrSsTtUuVvWwXx';
    final oldEncrypted = legacy.Encrypter(
      legacy.AES(legacy.Key.fromUtf8(oldKey), mode: legacy.AESMode.cbc),
    ).encrypt('Plain Text AES', iv: legacy.IV.fromUtf8(oldIv)).base64;

    final decrypted = await aes.decrypt(
      key: utf8.encode(oldKey),
      iv: utf8.encode(oldIv),
      encrypted: base64.decode(oldEncrypted),
      mode: CryptoVaultAesMode.cbc,
    );

    expect(utf8.decode(decrypted), 'Plain Text AES');
  });
}
