import 'package:crypto_vault/crypto_vault.dart';
import 'package:crypto_vault/src/internal/crypto_vault_hpke_default.dart';
import 'package:crypto_vault/src/platform/messages.g.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';

import '../crypto_vault_test_helpers.dart';

/// Stands in for the native side. It records the calls and answers with the
/// shape of one platform: Android gives private key bytes, iOS gives a handle.
class FakeHpkeApi extends Fake implements HpkeHostApi {
  FakeHpkeApi({this.android = true});

  final bool android;
  PlatformException? error;
  final List<String> calls = [];
  HpkeKeyMessage? lastKey;
  Uint8List? lastInfo;
  HpkeSuiteMessage? lastSuite;

  void _enter(String name) {
    calls.add(name);
    final failure = error;
    if (failure != null) throw failure;
  }

  @override
  Future<bool> isSupported(HpkeSuiteMessage suite) async {
    _enter('isSupported');
    lastSuite = suite;
    return suite == HpkeSuiteMessage.x25519;
  }

  @override
  Future<HpkeKeyMessage> generateKey(HpkeSuiteMessage suite) async {
    _enter('generateKey');
    lastSuite = suite;
    return HpkeKeyMessage(
      suite: suite,
      publicKey: Uint8List.fromList([1, 2, 3]),
      // The channel hands out views that cannot be changed.
      privateKey:
          android ? Uint8List.fromList([9, 9, 9]).asUnmodifiableView() : null,
      handle: android ? null : 'handle-1',
    );
  }

  @override
  Future<Uint8List> encrypt(
    Uint8List recipientPublicKey,
    Uint8List plainText,
    Uint8List info,
    HpkeSuiteMessage suite,
  ) async {
    _enter('encrypt');
    lastInfo = info;
    lastSuite = suite;
    return Uint8List.fromList([7]);
  }

  @override
  Future<Uint8List> decrypt(
    HpkeKeyMessage key,
    Uint8List encrypted,
    Uint8List info,
  ) async {
    _enter('decrypt');
    lastKey = key;
    lastInfo = info;
    return Uint8List.fromList([8]);
  }

  @override
  Future<void> releaseKey(HpkeKeyMessage key) async {
    _enter('releaseKey');
    lastKey = key;
  }
}

void main() {
  final info = Uint8List.fromList([1, 2]);
  final empty = Uint8List(0);

  test('maps the suite on every call', () async {
    final api = FakeHpkeApi();
    final hpke = CryptoVaultHpkeDefault(api: api);

    await hpke.isSupported(CryptoVaultHpkeSuite.xWing);
    expect(api.lastSuite, HpkeSuiteMessage.xWing);
    await hpke.encrypt(
      recipientPublicKey: empty,
      plainText: empty,
      info: info,
    );
    expect(api.lastSuite, HpkeSuiteMessage.x25519);
  });

  test('passes info unchanged and accepts an empty info', () async {
    final api = FakeHpkeApi();
    final hpke = CryptoVaultHpkeDefault(api: api);

    await hpke.encrypt(
      recipientPublicKey: empty,
      plainText: empty,
      info: empty,
    );
    expect(api.lastInfo, isEmpty);
    await hpke.encrypt(
      recipientPublicKey: empty,
      plainText: empty,
      info: info,
    );
    expect(api.lastInfo, info);
  });

  test('an Android key pair sends its private key and no handle', () async {
    final api = FakeHpkeApi(android: true);
    final hpke = CryptoVaultHpkeDefault(api: api);

    final pair = await hpke.generateKey(suite: CryptoVaultHpkeSuite.xWing);
    expect(pair.suite, CryptoVaultHpkeSuite.xWing);
    expect(pair.publicKeyBytes, [1, 2, 3]);

    await hpke.decrypt(keyPair: pair, encrypted: empty, info: info);
    expect(api.lastKey!.privateKey, [9, 9, 9]);
    expect(api.lastKey!.handle, isNull);
    expect(api.lastKey!.suite, HpkeSuiteMessage.xWing);
  });

  test('an iOS key pair sends its handle and no private key', () async {
    final api = FakeHpkeApi(android: false);
    final hpke = CryptoVaultHpkeDefault(api: api);

    final pair = await hpke.generateKey();
    await hpke.decrypt(keyPair: pair, encrypted: empty, info: info);
    expect(api.lastKey!.handle, 'handle-1');
    expect(api.lastKey!.privateKey, isNull);
  });

  test('dispose zeroes the Android bytes and releases once',
      () async {
    final api = FakeHpkeApi(android: true);
    final hpke = CryptoVaultHpkeDefault(api: api);
    final pair = await hpke.generateKey();
    final privateKey = pair.internalPrivateKey!;

    await pair.dispose();
    await pair.dispose();

    expect(privateKey, [0, 0, 0]);
    expect(api.calls.where((c) => c == 'releaseKey'), hasLength(1));
  });

  test('dispose releases the iOS handle', () async {
    final api = FakeHpkeApi(android: false);
    final pair = await CryptoVaultHpkeDefault(api: api).generateKey();

    await pair.dispose();

    expect(api.lastKey!.handle, 'handle-1');
  });

  group('error codes', () {
    final cases = {
      'INVALID_KEY': CryptoVaultErrorCode.invalidKey,
      'INVALID_ARGUMENT': CryptoVaultErrorCode.invalidArgument,
      'INTEGRITY_CHECK_FAILED': CryptoVaultErrorCode.integrityCheckFailed,
      'KEY_NOT_FOUND': CryptoVaultErrorCode.keyNotFound,
      'ALGORITHM_NOT_SUPPORTED': CryptoVaultErrorCode.algorithmNotSupported,
      'UNKNOWN': CryptoVaultErrorCode.unknown,
    };
    for (final entry in cases.entries) {
      test('${entry.key} becomes ${entry.value.name}', () async {
        final api = FakeHpkeApi()..error = PlatformException(code: entry.key);
        final hpke = CryptoVaultHpkeDefault(api: api);

        await expectLater(
          hpke.encrypt(recipientPublicKey: empty, plainText: empty, info: info),
          throwsCode(entry.value),
        );
        await expectLater(
          hpke.generateKey(),
          throwsCode(entry.value),
        );
      });
    }
  });
}
