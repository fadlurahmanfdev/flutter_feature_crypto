import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:crypto_vault/crypto_vault.dart';
import 'package:flutter_test/flutter_test.dart';

import '../crypto_vault_test_helpers.dart';

/// `test/vectors/ecdh-p256-v1.json` is a copy of `Vectors/ecdh-p256-v1.json` in
/// swift_feature_crypto (commit ad65326). The values come from RFC 5903 and
/// OpenSSL. The file is not edited here. The file holds 65-byte SEC 1 points, and
/// the plugin uses the 91-byte X.509 form, so this test adds the fixed header.
void main() {
  final file = jsonDecode(
    File('test/vectors/ecdh-p256-v1.json').readAsStringSync(),
  ) as Map<String, dynamic>;
  final p256 = CryptoVaultEcdh();

  // The fixed 26-byte header of an X.509 P-256 public key (RFC 5480).
  final spkiHeader = hex(
    '3059301306072a8648ce3d020106082a8648ce3d030107034200',
  );
  Uint8List spki(String point) =>
      Uint8List.fromList([...spkiHeader, ...hex(point)]);

  // PKCS#8 wrapper of a P-256 scalar, without the optional public key.
  Uint8List pkcs8(String scalar) => hex(
        '3041020100301306072a8648ce3d020106082a8648ce3d030107042730250201010420'
        '$scalar',
      );

  Map<String, dynamic> derived() =>
      (file['derived']['vectors'] as List).first as Map<String, dynamic>;

  test('both sides derive every key of the file', () async {
    final v = derived();
    final salt = hex(v['salt']);
    for (final party in (v['parties'] as List).cast<Map<String, dynamic>>()) {
      for (final k in (v['keys'] as List).cast<Map<String, dynamic>>()) {
        expect(
          await p256.deriveAesKey(
            privateKey: pkcs8(party['privateKey']),
            peerPublicKey: spki(party['peerPublicKey']),
            info: hex(k['info']),
            salt: salt,
          ),
          hex(k['key']),
          reason: party['name'],
        );
      }
    }
  });

  test('every rejected peer key ends in invalidKey', () async {
    final party = (derived()['parties'] as List).first as Map<String, dynamic>;
    for (final v in (file['rejectedPeerKeys']['vectors'] as List)
        .cast<Map<String, dynamic>>()) {
      await expectLater(
        p256.deriveAesKey(
          privateKey: pkcs8(party['privateKey']),
          peerPublicKey: spki(v['publicKey']),
          info: hex('00'),
          salt: hex('00'),
        ),
        throwsCode(CryptoVaultErrorCode.invalidKey),
        reason: v['name'],
      );
    }
  });
}
