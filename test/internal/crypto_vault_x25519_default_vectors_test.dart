import 'dart:convert';
import 'dart:io';

import 'package:crypto_vault/crypto_vault.dart';
import 'package:cryptography/cryptography.dart';
import 'package:flutter_test/flutter_test.dart';

import '../crypto_vault_test_helpers.dart';

/// `test/vectors/ecdh-hkdf-v1.json` is a copy of `Vectors/ecdh-hkdf-v1.json` in
/// swift_feature_crypto (commit ad65326). The values come from RFC 7748, RFC 5869
/// and OpenSSL. The file is not edited here. Every platform must reach the same
/// keys and refuse the same peer keys.
void main() {
  final file = jsonDecode(
    File('test/vectors/ecdh-hkdf-v1.json').readAsStringSync(),
  ) as Map<String, dynamic>;
  final x25519 = CryptoVaultX25519();

  List<Map<String, dynamic>> section(String name) =>
      (file[name] as List).cast<Map<String, dynamic>>();

  test('RFC 7748 shared secret, through the package', () async {
    for (final v in section('x25519')) {
      final algorithm = X25519();
      final secret = await algorithm.sharedSecretKey(
        keyPair: await algorithm.newKeyPairFromSeed(hex(v['alicePrivate'])),
        remotePublicKey: SimplePublicKey(
          hex(v['bobPublic']),
          type: KeyPairType.x25519,
        ),
      );
      expect(await secret.extractBytes(), hex(v['shared']), reason: v['name']);
    }
  });

  test('RFC 5869 A.1, through the package', () async {
    for (final v in section('hkdf')) {
      final okm = hex(v['okm']);
      final key =
          await Hkdf(hmac: Hmac.sha256(), outputLength: okm.length).deriveKey(
        secretKey: SecretKey(hex(v['ikm'])),
        nonce: hex(v['salt']),
        info: hex(v['info']),
      );
      expect(await key.extractBytes(), okm, reason: v['name']);
    }
  });

  test('both sides derive every key of the file', () async {
    for (final v in section('derived')) {
      final salt = hex(v['salt']);
      for (final party in (v['parties'] as List).cast<Map<String, dynamic>>()) {
        for (final k in (v['keys'] as List).cast<Map<String, dynamic>>()) {
          expect(
            await x25519.deriveAesKey(
              privateKey: hex(party['privateKey']),
              peerPublicKey: hex(party['peerPublicKey']),
              info: hex(k['info']),
              salt: salt,
            ),
            hex(k['key']),
            reason: '${v['name']} ${party['name']}',
          );
        }
      }
    }
  });

  test('every rejected peer key ends in invalidKey', () async {
    final party = (section('derived').first['parties'] as List).first
        as Map<String, dynamic>;
    for (final v in section('rejectedPeerKeys')) {
      await expectLater(
        x25519.deriveAesKey(
          privateKey: hex(party['privateKey']),
          peerPublicKey: hex(v['publicKey']),
          info: hex('00'),
          salt: hex('00'),
        ),
        throwsCode(CryptoVaultErrorCode.invalidKey),
        reason: v['name'],
      );
    }
  });
}
