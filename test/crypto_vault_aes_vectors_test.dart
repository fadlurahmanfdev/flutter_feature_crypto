import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:crypto_vault/crypto_vault.dart';
import 'package:crypto_vault/src/aes/crypto_vault_aes_default.dart';
import 'package:flutter_test/flutter_test.dart';

import 'crypto_vault_test_helpers.dart';

/// `test/vectors/aes-gcm-v1.json` is a copy of `Vectors/aes-gcm-v1.json` in
/// swift_feature_crypto. Both libraries and the Android library must pass it,
/// so the payload is the same on every platform.
void main() {
  final file = jsonDecode(
    File('test/vectors/aes-gcm-v1.json').readAsStringSync(),
  ) as Map<String, dynamic>;
  final aes = CryptoVaultAesDefault();

  List<Map<String, dynamic>> section(String name) =>
      (file[name] as List).cast<Map<String, dynamic>>();

  test('opens and rebuilds every payload vector', () async {
    for (final v in section('payloads')) {
      final key = hex(v['key']);
      final aad = hex(v['aad']);
      final payload = hex(v['payload']);

      expect(
        await aes.decrypt(key: key, payload: payload, aad: aad),
        hex(v['plaintext']),
        reason: v['name'],
      );
      expect(
        await aes.encryptWithNonce(
          key: key,
          plainText: hex(v['plaintext']),
          aad: aad,
          nonce: hex(v['nonce']),
        ),
        payload,
        reason: v['name'],
      );
    }
  });

  test('every negative vector fails the same way', () async {
    for (final v in section('negative')) {
      await expectLater(
        aes.decrypt(
          key: hex(v['key']),
          payload: hex(v['payload']),
          aad: hex(v['aad']),
        ),
        throwsA(
          isA<CryptoVaultException>()
              .having(
                (e) => e.code,
                'code',
                CryptoVaultErrorCode.integrityCheckFailed,
              )
              .having((e) => e.message, 'message', 'Failed to decrypt with AES'),
        ),
        reason: v['name'],
      );
    }
  });
}
