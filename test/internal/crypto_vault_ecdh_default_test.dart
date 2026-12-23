import 'dart:convert';
import 'dart:typed_data';

import 'package:crypto_vault/crypto_vault.dart';
import 'package:flutter_test/flutter_test.dart';

import '../crypto_vault_test_helpers.dart';

// Made with the JDK, following the Android library's code.
const javaPrivateKey =
    '3041020100301306072a8648ce3d020106082a8648ce3d030107042730250201'
    '0104206f8f0750d095147e1f09e61b3e7ed56f97db02854d8e505f4e3b3495fa'
    'f638b5';
const javaPeerPublicKey =
    '3059301306072a8648ce3d020106082a8648ce3d03010703420004a2cd3741df'
    'ee4d613299423cd19d4715a9f7887ed04bfbaabad292bb95a1b17c778f66b509'
    '39ae8acc444720c882b9df1b93587e9fdcac8975279734c9f24719';
const javaDerivedKey =
    '77c13e00b19cdc0b7782222cac0d76dd6222340bd480050aea19fd9a8811075e';

void main() {
  final p256 = CryptoVaultEcdh();
  final info = Uint8List.fromList(utf8.encode('com.example/v1/session-key'));
  final salt = Uint8List.fromList(utf8.encode('com.example/v1/salt'));

  Future<Uint8List> derive(
    CryptoVaultKeyPair own,
    CryptoVaultKeyPair peer, {
    Uint8List? withInfo,
    Uint8List? withSalt,
  }) =>
      p256.deriveAesKey(
        privateKey: own.privateKeyBytes,
        peerPublicKey: peer.publicKeyBytes,
        info: withInfo ?? info,
        salt: withSalt ?? salt,
      );

  test('reads a key pair made with the JDK', () async {
    expect(
      await p256.deriveAesKey(
        privateKey: hex(javaPrivateKey),
        peerPublicKey: hex(javaPeerPublicKey),
        info: Uint8List.fromList(utf8.encode('com.example/v1/interop')),
        salt: Uint8List.fromList(utf8.encode('salt')),
      ),
      hex(javaDerivedKey),
    );
  });

  test('both sides derive the same 32-byte key, in either role', () async {
    final alice = await p256.generateKey();
    final bob = await p256.generateKey();
    expect(alice.publicKeyBytes, hasLength(91));

    final key = await derive(alice, bob);

    expect(key, hasLength(32));
    expect(await derive(bob, alice), key);
  });

  test('another salt, another info or another peer gives another key',
      () async {
    final alice = await p256.generateKey();
    final bob = await p256.generateKey();
    final carol = await p256.generateKey();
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
    final alice = await p256.generateKey();
    final bob = await p256.generateKey();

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

  test('refuses a peer key that is not a plain X.509 P-256 key', () async {
    final alice = await p256.generateKey();
    final bob = await p256.generateKey();
    final key = bob.publicKeyBytes;
    final cases = <String, Uint8List>{
      'empty': Uint8List(0),
      'only the 65-byte point': key.sublist(26),
      'trailing byte': Uint8List.fromList([...key, 0]),
      'cut short': key.sublist(0, key.length - 1),
      'other curve identifier': Uint8List.fromList(key)..[20] ^= 1,
      'compressed tag': Uint8List.fromList(key)..[26] = 0x02,
      'off the curve': Uint8List.fromList(key)..[key.length - 1] ^= 1,
    };

    for (final entry in cases.entries) {
      await expectLater(
        p256.deriveAesKey(
          privateKey: alice.privateKeyBytes,
          peerPublicKey: entry.value,
          info: info,
          salt: salt,
        ),
        throwsCode(CryptoVaultErrorCode.invalidKey),
        reason: entry.key,
      );
    }
  });

  test('refuses a private key that is not PKCS#8 P-256', () async {
    final bob = await p256.generateKey();

    for (final key in [Uint8List(0), Uint8List(32), bob.publicKeyBytes]) {
      await expectLater(
        p256.deriveAesKey(
          privateKey: key,
          peerPublicKey: bob.publicKeyBytes,
          info: info,
          salt: salt,
        ),
        throwsCode(CryptoVaultErrorCode.invalidKey),
      );
    }
  });
}
