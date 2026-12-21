import 'dart:convert';
import 'dart:typed_data';

import 'package:crypto_vault/crypto_vault.dart';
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
  final ed25519 = CryptoVaultEd25519();
  final data = utf8.encode('Plain Text Ed25519');

  // RFC 8032 section 7.1, tests 1 to 3: secret, public, message, signature.
  const vectors = [
    (
      '9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60',
      'd75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a',
      '',
      'e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155'
          '5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b',
    ),
    (
      '4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb',
      '3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c',
      '72',
      '92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da'
          '085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00',
    ),
    (
      'c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7',
      'fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025',
      'af82',
      '6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac'
          '18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a',
    ),
  ];

  for (final (index, (secret, public, message, signature)) in vectors.indexed) {
    test('RFC 8032 test ${index + 1}', () async {
      expect(
        await ed25519.sign(privateKey: hex(secret), data: hex(message)),
        hex(signature),
      );
      expect(
        await ed25519.verify(
          publicKey: hex(public),
          data: hex(message),
          signature: hex(signature),
        ),
        true,
      );
    });
  }

  // The migration path described in the README.
  test('signs and verifies like 0.x', () async {
    final oldPrivateKey = base64.decode(
      'kAy6OXxLp6rdipTTpeoC71tetxs2xdk0K8WkNoXmDt3s'
      'JE7SDJ+PlQd25nCVYFZg00vrTsnLC2MA0Cl7/W2GvQ==',
    );
    final oldPublicKey = base64.decode(
      '7CRO0gyfj5UHduZwlWBWYNNL607JywtjANApe/1thr0=',
    );
    final oldSignature = base64.decode(
      'LTuaIio3f7r3KiWqLnM4hKa1v7WVVHqmC+AEQ/LV47+'
      'M3Tj9/yI7WNi16z8lafhIfvsi1g1SQH5fwErbvbufDg==',
    );
    final text = utf8.encode('Plain Text Ed25519');

    expect(
      await ed25519.sign(
        privateKey: oldPrivateKey.sublist(0, 32),
        data: text,
      ),
      oldSignature,
    );
    expect(
      await ed25519.verify(
        publicKey: oldPublicKey,
        data: text,
        signature: oldSignature,
      ),
      true,
    );
  });

  test('generates a 32-byte key pair that signs and verifies', () async {
    final keyPair = await ed25519.generateKey();
    expect(keyPair.privateKeyBytes, hasLength(32));
    expect(keyPair.publicKeyBytes, hasLength(32));

    final signature = await ed25519.sign(
      privateKey: keyPair.privateKeyBytes,
      data: data,
    );
    expect(signature, hasLength(64));

    Future<bool> verify(Uint8List data, Uint8List signature) => ed25519.verify(
          publicKey: keyPair.publicKeyBytes,
          data: data,
          signature: signature,
        );

    expect(await verify(data, signature), true);
    expect(await verify(utf8.encode('other'), signature), false);
    for (final index in [0, 40]) {
      final changed = Uint8List.fromList(signature)..[index] ^= 1;
      expect(await verify(data, changed), false);
    }
    expect(await verify(data, Uint8List(10)), false);
    expect(await verify(data, Uint8List(64)..fillRange(0, 64, 255)), false);

    final other = await ed25519.generateKey();
    expect(
      await ed25519.verify(
        publicKey: other.publicKeyBytes,
        data: data,
        signature: signature,
      ),
      false,
    );
  });

  test('rejects keys that are not 32 bytes', () async {
    await expectLater(
      ed25519.sign(privateKey: Uint8List(64), data: data),
      throwsCode(CryptoVaultErrorCode.invalidKey),
    );
    await expectLater(
      ed25519.verify(
        publicKey: Uint8List(31),
        data: data,
        signature: Uint8List(64),
      ),
      throwsCode(CryptoVaultErrorCode.invalidKey),
    );
  });

  test('two instances swap roles on one key', () async {
    final a = CryptoVaultEd25519();
    final b = CryptoVaultEd25519();
    final keyPair = await a.generateKey();

    final fromB = await b.sign(privateKey: keyPair.privateKeyBytes, data: data);
    expect(
      await a.verify(
        publicKey: keyPair.publicKeyBytes,
        data: data,
        signature: fromB,
      ),
      true,
    );
  });

  test('a signature of 63 or 65 bytes is false', () async {
    final keyPair = await ed25519.generateKey();
    final signature = await ed25519.sign(
      privateKey: keyPair.privateKeyBytes,
      data: data,
    );

    for (final bad in [signature.sublist(0, 63), Uint8List(65)]) {
      expect(
        await ed25519.verify(
          publicKey: keyPair.publicKeyBytes,
          data: data,
          signature: bad,
        ),
        false,
      );
    }
  });

  test('data over 16 MiB is refused when signing and verifying', () async {
    final big = Uint8List(16 * 1024 * 1024 + 1);
    final keyPair = await ed25519.generateKey();

    await expectLater(
      ed25519.sign(privateKey: keyPair.privateKeyBytes, data: big),
      throwsCode(CryptoVaultErrorCode.invalidArgument),
    );
    await expectLater(
      ed25519.verify(
        publicKey: keyPair.publicKeyBytes,
        data: big,
        signature: Uint8List(64),
      ),
      throwsCode(CryptoVaultErrorCode.invalidArgument),
    );
  });

  test('data of exactly 16 MiB is signed', () async {
    final limit = Uint8List(16 * 1024 * 1024);
    final keyPair = await ed25519.generateKey();

    final signature = await ed25519.sign(
      privateKey: keyPair.privateKeyBytes,
      data: limit,
    );
    expect(signature, hasLength(64));
  });
}
