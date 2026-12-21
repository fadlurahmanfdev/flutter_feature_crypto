import 'dart:typed_data';

import 'dart:convert';

import 'package:crypto_vault/crypto_vault.dart';
import 'package:flutter_test/flutter_test.dart';

import '../crypto_vault_test_helpers.dart';

void main() {
  final x25519 = CryptoVaultX25519();
  final info = Uint8List.fromList(utf8.encode('com.example/v1/session-key'));
  final salt = Uint8List.fromList(utf8.encode('com.example/v1/salt'));

  Future<Uint8List> derive(
    CryptoVaultKeyPair own,
    CryptoVaultKeyPair peer, {
    Uint8List? withInfo,
    Uint8List? withSalt,
  }) =>
      x25519.deriveAesKey(
        privateKey: own.privateKeyBytes,
        peerPublicKey: peer.publicKeyBytes,
        info: withInfo ?? info,
        salt: withSalt ?? salt,
      );

  test('both sides derive the same 32-byte key, in either role', () async {
    final alice = await x25519.generateKey();
    final bob = await x25519.generateKey();
    expect(alice.publicKeyBytes, hasLength(32));
    expect(alice.privateKeyBytes, hasLength(32));

    final key = await derive(alice, bob);

    expect(key, hasLength(32));
    expect(await derive(bob, alice), key);
  });

  test('another salt, another info or another peer gives another key',
      () async {
    final alice = await x25519.generateKey();
    final bob = await x25519.generateKey();
    final carol = await x25519.generateKey();
    final key = await derive(alice, bob);

    expect(await derive(alice, bob, withSalt: Uint8List(1)), isNot(key));
    expect(
      await derive(
        alice,
        bob,
        withInfo: Uint8List.fromList(utf8.encode('other purpose')),
      ),
      isNot(key),
    );
    expect(await derive(alice, carol), isNot(key));
  });

  test('an empty salt is the same as 32 zero bytes, and info may be empty',
      () async {
    final alice = await x25519.generateKey();
    final bob = await x25519.generateKey();

    expect(
      await derive(alice, bob, withSalt: Uint8List(0), withInfo: Uint8List(0)),
      await derive(
        alice,
        bob,
        withSalt: Uint8List(32),
        withInfo: Uint8List(0),
      ),
    );
  });

  test('a changed byte of a key gives another key or an error', () async {
    final alice = await x25519.generateKey();
    final bob = await x25519.generateKey();
    final key = await derive(alice, bob);
    final changed = Uint8List.fromList(bob.publicKeyBytes)..[5] ^= 1;

    final other = await x25519.deriveAesKey(
      privateKey: alice.privateKeyBytes,
      peerPublicKey: changed,
      info: info,
      salt: salt,
    );

    expect(other, isNot(key));
  });

  test('rejects keys of the wrong length', () async {
    final bob = await x25519.generateKey();

    for (final length in [0, 31, 33]) {
      await expectLater(
        x25519.deriveAesKey(
          privateKey: Uint8List(length),
          peerPublicKey: bob.publicKeyBytes,
          info: info,
          salt: salt,
        ),
        throwsCode(CryptoVaultErrorCode.invalidKey),
        reason: 'private key of $length bytes',
      );
      await expectLater(
        x25519.deriveAesKey(
          privateKey: bob.privateKeyBytes,
          peerPublicKey: Uint8List(length),
          info: info,
          salt: salt,
        ),
        throwsCode(CryptoVaultErrorCode.invalidKey),
        reason: 'public key of $length bytes',
      );
    }
  });
}
