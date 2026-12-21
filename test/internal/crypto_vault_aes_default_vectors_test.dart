import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:crypto_vault/crypto_vault.dart';
import 'package:crypto_vault/src/internal/crypto_vault_aes_default.dart';
import 'package:flutter_test/flutter_test.dart';

import '../crypto_vault_test_helpers.dart';

/// `test/vectors/aes-gcm-v1.json` is a copy of `Vectors/aes-gcm-v1.json` in
/// swift_feature_crypto (commit 86738a7). The values come from NIST and are not
/// edited here. Every platform must pass the same file, so the sealed form is
/// `nonce | cipher text | tag` everywhere.
void main() {
  final file = jsonDecode(
    File('test/vectors/aes-gcm-v1.json').readAsStringSync(),
  ) as Map<String, dynamic>;
  final aes = CryptoVaultAesDefault();

  List<Map<String, dynamic>> section(String name) =>
      (file[name] as List).cast<Map<String, dynamic>>();

  test('primitive vectors rebuild nonce, cipher text and tag', () async {
    for (final v in section('primitive')) {
      final sealed = await aes.encryptWithNonce(
        key: hex(v['key']),
        plainText: hex(v['plaintext']),
        aad: hex(v['aad']),
        nonce: hex(v['nonce']),
      );
      expect(
        sealed,
        Uint8List.fromList(
          [...hex(v['nonce']), ...hex(v['ciphertext']), ...hex(v['tag'])],
        ),
        reason: v['name'],
      );
    }
  });

  test('sealed vectors open, and sealing with the nonce reproduces them',
      () async {
    for (final v in section('sealed')) {
      final key = hex(v['key']);
      final aad = hex(v['aad']);
      final sealed = hex(v['sealed']);

      expect(
        await aes.decrypt(key: key, payload: sealed, aad: aad),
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
        sealed,
        reason: v['name'],
      );
    }
  });

  test('every negative vector fails the same way', () async {
    for (final v in section('negative')) {
      await expectLater(
        aes.decrypt(
          key: hex(v['key']),
          payload: hex(v['sealed']),
          aad: hex(v['aad']),
        ),
        throwsA(
          isA<CryptoVaultException>()
              .having(
                (e) => e.code,
                'code',
                CryptoVaultErrorCode.integrityCheckFailed,
              )
              .having(
                  (e) => e.message, 'message', 'Failed to decrypt with AES'),
        ),
        reason: v['name'],
      );
    }
  });
}
