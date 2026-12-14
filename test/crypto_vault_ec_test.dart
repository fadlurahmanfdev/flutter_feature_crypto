import 'dart:convert';
import 'dart:typed_data';

import 'package:crypto_vault/crypto_vault.dart';
import 'package:crypto_vault/src/ec/crypto_vault_ec_key_codec.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:pointycastle/export.dart';

import 'crypto_vault_test_helpers.dart';

// Made with the JDK, following the Android library's code.
const javaPrivateKey =
    '3041020100301306072a8648ce3d020106082a8648ce3d030107042730250201'
    '0104206f8f0750d095147e1f09e61b3e7ed56f97db02854d8e505f4e3b3495fa'
    'f638b5';
const javaPublicKey =
    '3059301306072a8648ce3d020106082a8648ce3d03010703420004761b9e8fc2'
    '3acca202c8cfa78292307f8f0dcd0bed05350683d48ad5af06f2b6b9f87779a0'
    'f63a2f49d051524382c2d5772774fa657bf624633f5c2bf2fe897b';
const javaEcies =
    '0000005b3059301306072a8648ce3d020106082a8648ce3d030107034200042d'
    'a0f15fb90c183388a857776545a94245f64bb25b3c2d5cbc7c7d6c3d6647d1b6'
    '21605c3e06e07f3c4b47ea626860f22a0a487d803be8f5d70327007f35aeb535'
    '99e35deb70a886dc9a1214f1f77f0fbf879bf131336aedcdfe9ca03c3dfb77c8'
    '7b24bbc0db93775955afa1ddb1';
const javaSignature =
    '304402207e31b8b4af901b4b1762d80e85110f6ff587eee1c1fb7abacff43b74'
    'ddc571fb02206e31b261e1130145b4f144996c4fcf61eb0371f2e64f473c8e5c'
    '2ffe899a100d';
const javaPeerPublicKey =
    '3059301306072a8648ce3d020106082a8648ce3d03010703420004a2cd3741df'
    'ee4d613299423cd19d4715a9f7887ed04bfbaabad292bb95a1b17c778f66b509'
    '39ae8acc444720c882b9df1b93587e9fdcac8975279734c9f24719';
const javaDerivedKey =
    '77c13e00b19cdc0b7782222cac0d76dd6222340bd480050aea19fd9a8811075e';

void main() {
  final ec = CryptoVaultEc();
  final plainText = utf8.encode('Plain Text Interop');

  test('RFC 6979 signatures for P-256 and SHA-256', () async {
    final d = BigInt.parse(
      'C9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721',
      radix: 16,
    );
    final domain = CryptoVaultEcKeyCodec.domain;
    final privateKey = CryptoVaultEcKeyCodec.encodePrivateKey(
      ECPrivateKey(d, domain),
    );
    final publicKey = CryptoVaultEcKeyCodec.encodePublicKey(
      ECPublicKey(domain.G * d, domain),
    );
    const vectors = {
      'sample': (
        'EFD48B2AACB6A8FD1140DD9CD45E81D69D2C877B56AAF991C34D0EA84EAF3716',
        'F7CB1C942D657C41D436C7A1B6E29F65F3E900DBB9AFF4064DC4AB2F843ACDA8',
      ),
      'test': (
        'F1ABB023518351CD71D881567B1EA663ED3EFCF6C5132B354F28D3B0B7D38367',
        '019F4113742A2B14BD25926B49C649155F267E60D3814B4C0CC84250E46F0083',
      ),
    };

    for (final MapEntry(key: message, value: (r, s)) in vectors.entries) {
      final data = utf8.encode(message);
      final signature = await ec.sign(privateKey: privateKey, data: data);
      expect(
        signature,
        CryptoVaultEcKeyCodec.encodeSignature(
          ECSignature(BigInt.parse(r, radix: 16), BigInt.parse(s, radix: 16)),
        ),
      );
      expect(
        await ec.verify(
          publicKey: publicKey,
          data: data,
          signature: signature,
        ),
        true,
      );
    }
  });

  test('reads Java keys, signatures, derived keys and ECIES', () async {
    expect(
      await ec.verify(
        publicKey: hex(javaPublicKey),
        data: plainText,
        signature: hex(javaSignature),
      ),
      true,
    );
    expect(
      await ec.decrypt(
        privateKey: hex(javaPrivateKey),
        encrypted: hex(javaEcies),
      ),
      plainText,
    );
    expect(
      await ec.deriveAesKey(
        privateKey: hex(javaPrivateKey),
        peerPublicKey: hex(javaPeerPublicKey),
        info: utf8.encode('com.example/v1/interop'),
        salt: utf8.encode('salt'),
      ),
      hex(javaDerivedKey),
    );
  });

  test('signs, encrypts and agrees with new keys', () async {
    final alice = await ec.generateKey();
    final bob = await ec.generateKey();
    final info = utf8.encode('info');

    final signature = await ec.sign(
      privateKey: alice.privateKeyBytes,
      data: plainText,
    );
    Future<bool> verify(Uint8List data, Uint8List signature) => ec.verify(
          publicKey: alice.publicKeyBytes,
          data: data,
          signature: signature,
        );
    expect(await verify(plainText, signature), true);
    expect(await verify(utf8.encode('other'), signature), false);
    expect(await verify(plainText, Uint8List(10)), false);
    expect(
      await verify(plainText, Uint8List.fromList([...signature, 0])),
      false,
    );

    final encrypted = await ec.encrypt(
      publicKey: bob.publicKeyBytes,
      plainText: plainText,
    );
    expect(
      await ec.decrypt(
        privateKey: bob.privateKeyBytes,
        encrypted: encrypted,
      ),
      plainText,
    );
    await expectLater(
      ec.decrypt(
        privateKey: alice.privateKeyBytes,
        encrypted: encrypted,
      ),
      throwsCode(CryptoVaultErrorCode.integrityCheckFailed),
    );
    final changed = Uint8List.fromList(encrypted)..[encrypted.length - 1] ^= 1;
    await expectLater(
      ec.decrypt(privateKey: bob.privateKeyBytes, encrypted: changed),
      throwsCode(CryptoVaultErrorCode.integrityCheckFailed),
    );

    Future<Uint8List> derive(
      CryptoVaultKeyPair own,
      CryptoVaultKeyPair peer,
    ) =>
        ec.deriveAesKey(
          privateKey: own.privateKeyBytes,
          peerPublicKey: peer.publicKeyBytes,
          info: info,
        );
    expect(await derive(alice, bob), await derive(bob, alice));
  });

  test('rejects bad input', () async {
    final keyPair = await ec.generateKey();
    final offCurve = Uint8List.fromList(keyPair.publicKeyBytes)
      ..[keyPair.publicKeyBytes.length - 1] ^= 1;

    for (final publicKey in [offCurve, Uint8List(10)]) {
      await expectLater(
        ec.encrypt(publicKey: publicKey, plainText: plainText),
        throwsCode(CryptoVaultErrorCode.invalidKey),
      );
    }
    await expectLater(
      ec.sign(privateKey: Uint8List(10), data: plainText),
      throwsCode(CryptoVaultErrorCode.invalidKey),
    );
    await expectLater(
      ec.decrypt(
        privateKey: keyPair.privateKeyBytes,
        encrypted: Uint8List(20),
      ),
      throwsCode(CryptoVaultErrorCode.invalidArgument),
    );
    await expectLater(
      ec.deriveAesKey(
        privateKey: keyPair.privateKeyBytes,
        peerPublicKey: keyPair.publicKeyBytes,
        info: Uint8List(0),
      ),
      throwsCode(CryptoVaultErrorCode.invalidArgument),
    );
  });
}
