import 'dart:convert';
import 'dart:io';

import 'package:crypto_vault/crypto_vault.dart';
import 'package:flutter_test/flutter_test.dart';

import '../crypto_vault_test_helpers.dart';

/// `test/vectors/ed25519-v1.json` is a copy of `Vectors/ed25519-v1.json` in
/// swift_feature_crypto (commit 86738a7). The valid signatures come from RFC 8032
/// and OpenSSL. The file is not edited here. Every platform must accept the first
/// section and refuse the second, so the verification rules are the same
/// everywhere.
void main() {
  final file = jsonDecode(
    File('test/vectors/ed25519-v1.json').readAsStringSync(),
  ) as Map<String, dynamic>;
  final ed25519 = CryptoVaultEd25519();

  List<Map<String, dynamic>> section(String name) =>
      (file[name] as List).cast<Map<String, dynamic>>();

  test('valid signatures verify, and a signature from Dart verifies', () async {
    for (final v in section('signatures')) {
      final name = v['name'] as String;
      expect(
        await ed25519.verify(
          publicKey: hex(v['publicKey']),
          data: hex(v['message']),
          signature: hex(v['signature']),
        ),
        true,
        reason: name,
      );

      // A signer need not reproduce the bytes of the file, so verify instead.
      final signature = await ed25519.sign(
        privateKey: hex(v['seed']),
        data: hex(v['message']),
      );
      expect(
        await ed25519.verify(
          publicKey: hex(v['publicKey']),
          data: hex(v['message']),
          signature: signature,
        ),
        true,
        reason: name,
      );
    }
  });

  test('every rejected signature is refused', () async {
    for (final v in section('rejectedSignatures')) {
      // A bad signature gives false. A bad public key may throw invalidKey, as
      // in Kotlin. Nothing may give true.
      final bool accepted;
      try {
        accepted = await ed25519.verify(
          publicKey: hex(v['publicKey']),
          data: hex(v['message']),
          signature: hex(v['signature']),
        );
      } on CryptoVaultException catch (error) {
        expect(error.code, CryptoVaultErrorCode.invalidKey, reason: v['name']);
        continue;
      }
      expect(accepted, false, reason: v['name']);
    }
  });

  // The file above only holds signatures that already fail the curve equation.
  // A small-order key with R = identity and S = 0 passes that equation for some
  // messages, so only the small-order check refuses it.
  test('a forged signature for a small-order key is refused', () async {
    final identity = '01${'00' * 31}';
    final order2 = 'ecff${'ff' * 29}7f';
    final forged = hex('$identity${'00' * 32}');

    for (final key in [identity, order2]) {
      for (var i = 0; i < 16; i++) {
        bool accepted;
        try {
          accepted = await ed25519.verify(
            publicKey: hex(key),
            data: hex(i.toRadixString(16).padLeft(2, '0')),
            signature: forged,
          );
        } on CryptoVaultException catch (error) {
          expect(error.code, CryptoVaultErrorCode.invalidKey);
          continue;
        }
        expect(accepted, false, reason: 'key $key, message $i');
      }
    }
  });
}
