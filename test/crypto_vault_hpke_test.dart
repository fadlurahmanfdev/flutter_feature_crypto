import 'dart:convert';

import 'package:crypto_vault/crypto_vault.dart';
import 'package:crypto_vault/src/hpke/crypto_vault_hpke_default.dart';
import 'package:crypto_vault/src/platform/messages.g.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';

import 'crypto_vault_test_helpers.dart';

// Made with Tink 1.24.0, the engine of the Android library.
const tinkPrivateKey =
    '07cdee21cdf002fe4ded0f6f9da2d6bb50f8bdd95066f9a5123721e4c1eee683';
const tinkPublicKey =
    '6e981260e655feae541243e6bd20822b1c9f95053945133c08e3db97402b9035';
const tinkPayload =
    '38da8f8d5ba866e43d1c0d33069419bd0642019e18aa2da88590c838c7d3db71'
    '399d16b001db0625597e83db2cf84cc8cb6265c6000fe8ae4c5a1046962f83ed'
    'dab3';

class FakeXWingApi extends Fake implements HpkeXWingHostApi {
  PlatformException? error;
  List<Object?> lastCall = [];

  Future<T> _answer<T>(List<Object?> call, T value) async {
    lastCall = call;
    final failure = error;
    if (failure != null) throw failure;
    return value;
  }

  @override
  Future<bool> isSupported() => _answer(['isSupported'], true);

  @override
  Future<HpkeKeyPairMessage> generateKey() => _answer(
        ['generateKey'],
        HpkeKeyPairMessage(
          publicKey: Uint8List.fromList([1]),
          privateKey: Uint8List.fromList([2]),
        ),
      );

  @override
  Future<Uint8List> encrypt(
    Uint8List recipientPublicKey,
    Uint8List plainText,
    Uint8List info,
  ) =>
      _answer(
        ['encrypt', recipientPublicKey, plainText, info],
        Uint8List.fromList([3]),
      );

  @override
  Future<Uint8List> decrypt(
    Uint8List privateKey,
    Uint8List publicKey,
    Uint8List encrypted,
    Uint8List info,
  ) =>
      _answer(
        ['decrypt', privateKey, publicKey, encrypted, info],
        Uint8List.fromList([4]),
      );
}

void main() {
  final hpke = CryptoVaultHpke();
  final info = utf8.encode('com.example/v1/interop');
  final plainText = utf8.encode('Plain Text Interop');

  test('opens a payload made by Tink', () async {
    expect(
      await hpke.decrypt(
        recipientKeyPair: CryptoVaultKeyPair(
          publicKeyBytes: hex(tinkPublicKey),
          privateKeyBytes: hex(tinkPrivateKey),
        ),
        encrypted: hex(tinkPayload),
        info: info,
      ),
      plainText,
    );
  });

  test('round trip adds 48 bytes and uses a new ephemeral key', () async {
    final recipient = await hpke.generateKey();
    Future<Uint8List> seal() => hpke.encrypt(
          recipientPublicKey: recipient.publicKeyBytes,
          plainText: plainText,
          info: info,
        );

    final encrypted = await seal();
    expect(encrypted, hasLength(plainText.length + 48));
    expect(await seal(), isNot(encrypted));
    expect(
      await hpke.decrypt(
        recipientKeyPair: recipient,
        encrypted: encrypted,
        info: info,
      ),
      plainText,
    );
  });

  test('rejects changed data, another key or another info', () async {
    final recipient = await hpke.generateKey();
    final encrypted = await hpke.encrypt(
      recipientPublicKey: recipient.publicKeyBytes,
      plainText: plainText,
      info: info,
    );
    Matcher fails = throwsCode(CryptoVaultErrorCode.integrityCheckFailed);
    Future<Uint8List> open(
      Uint8List data, {
      CryptoVaultKeyPair? key,
      Uint8List? context,
    }) =>
        hpke.decrypt(
          recipientKeyPair: key ?? recipient,
          encrypted: data,
          info: context ?? info,
        );

    for (final index in [0, 32, encrypted.length - 1]) {
      final changed = Uint8List.fromList(encrypted)..[index] ^= 1;
      await expectLater(open(changed), fails);
    }
    await expectLater(open(encrypted.sublist(0, 40)), fails);
    await expectLater(open(encrypted, context: utf8.encode('other')), fails);
    await expectLater(
      open(encrypted, key: await hpke.generateKey()),
      fails,
    );
    await expectLater(
      open(encrypted, context: Uint8List(0)),
      throwsCode(CryptoVaultErrorCode.invalidArgument),
    );
  });

  test('sends X-Wing to the platform', () async {
    final api = FakeXWingApi();
    final hpke = CryptoVaultHpkeDefault(api: api);
    const suite = CryptoVaultHpkeSuite.xWing;
    final data = Uint8List.fromList([9]);

    expect(await hpke.isSupported(suite), true);
    final keyPair = await hpke.generateKey(suite: suite);
    expect(keyPair.publicKeyBytes, [1]);
    expect(keyPair.privateKeyBytes, [2]);
    expect(
      await hpke.encrypt(
        recipientPublicKey: data,
        plainText: data,
        info: data,
        suite: suite,
      ),
      [3],
    );
    expect(
      await hpke.decrypt(
        recipientKeyPair: keyPair,
        encrypted: data,
        info: data,
        suite: suite,
      ),
      [4],
    );
    expect(api.lastCall, [
      'decrypt',
      [2],
      [1],
      [9],
      [9],
    ]);

    api.error = PlatformException(code: 'UNIMPLEMENTED');
    await expectLater(hpke.generateKey(suite: suite), throwsUnimplementedError);
  });
}
