import 'dart:convert';
import 'dart:typed_data';

import 'package:crypto_vault/crypto_vault.dart';
import 'package:flutter_test/flutter_test.dart';

import 'crypto_vault_test_helpers.dart';

void main() {
  final x25519 = CryptoVaultX25519();
  final info = utf8.encode('com.example/v1/session-key');

  // RFC 7748, section 6.1.
  final alicePrivate = hex(
    '77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a',
  );
  final alicePublic = hex(
    '8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a',
  );
  final bobPrivate = hex(
    '5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb',
  );
  final bobPublic = hex(
    'de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f',
  );

  test('RFC 7748 Diffie-Hellman', () async {
    final shared = hex(
      '4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742',
    );
    expect(
      await x25519.generateSharedSecret(
        privateKey: alicePrivate,
        peerPublicKey: bobPublic,
      ),
      shared,
    );
    expect(
      await x25519.generateSharedSecret(
        privateKey: bobPrivate,
        peerPublicKey: alicePublic,
      ),
      shared,
    );
  });

  test('ignores the top bit of a public key, as RFC 7748 requires', () async {
    expect(
      await x25519.generateSharedSecret(
        privateKey: hex(
          '4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d',
        ),
        peerPublicKey: hex(
          'e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493',
        ),
      ),
      hex('95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957'),
    );
  });

  test('both sides derive the same 32-byte key', () async {
    final alice = await x25519.generateKey();
    final bob = await x25519.generateKey();
    expect(alice.publicKeyBytes, hasLength(32));
    expect(alice.privateKeyBytes, hasLength(32));

    Future<Uint8List> derive(
      CryptoVaultKeyPair own,
      CryptoVaultKeyPair peer, {
      Uint8List? salt,
    }) =>
        x25519.deriveAesKey(
          privateKey: own.privateKeyBytes,
          peerPublicKey: peer.publicKeyBytes,
          info: info,
          salt: salt,
        );

    final key = await derive(alice, bob);
    expect(key, hasLength(32));
    expect(await derive(bob, alice), key);
    expect(await derive(bob, alice, salt: utf8.encode('salt')), isNot(key));
  });

  test('rejects bad input', () async {
    await expectLater(
      x25519.generateSharedSecret(
        privateKey: alicePrivate,
        peerPublicKey: Uint8List(32),
      ),
      throwsCode(CryptoVaultErrorCode.invalidKey),
    );
    await expectLater(
      x25519.generateSharedSecret(
        privateKey: Uint8List(31),
        peerPublicKey: bobPublic,
      ),
      throwsCode(CryptoVaultErrorCode.invalidKey),
    );
    await expectLater(
      x25519.deriveAesKey(
        privateKey: alicePrivate,
        peerPublicKey: bobPublic,
        info: Uint8List(0),
      ),
      throwsCode(CryptoVaultErrorCode.invalidArgument),
    );
  });
}
