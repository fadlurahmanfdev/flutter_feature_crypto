import 'package:crypto_vault/crypto_vault.dart';
import 'package:crypto_vault/src/ec/crypto_vault_ec_key_store_default.dart';
import 'package:crypto_vault/src/platform/messages.g.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';

import 'crypto_vault_test_helpers.dart';

class FakeEcApi extends Fake implements EcKeyStoreHostApi {
  PlatformException? error;
  List<Object?> lastCall = [];

  Future<T> _answer<T>(List<Object?> call, T value) async {
    lastCall = call;
    final failure = error;
    if (failure != null) throw failure;
    return value;
  }

  @override
  Future<Uint8List> generateKey(
    String alias,
    bool strongBoxBacked,
    int? userAuthenticationValiditySeconds,
  ) =>
      _answer(
        [
          'generateKey',
          alias,
          strongBoxBacked,
          userAuthenticationValiditySeconds,
        ],
        Uint8List.fromList([1]),
      );

  @override
  Future<Uint8List> getPublicKey(String alias) =>
      _answer(['getPublicKey', alias], Uint8List.fromList([2]));

  @override
  Future<Uint8List> deriveAesKey(
    String alias,
    Uint8List peerPublicKey,
    Uint8List info,
    Uint8List salt,
  ) =>
      _answer(
        ['deriveAesKey', alias, peerPublicKey, info, salt],
        Uint8List.fromList([3]),
      );

  @override
  Future<Uint8List> sign(String alias, Uint8List data) =>
      _answer(['sign', alias, data], Uint8List.fromList([4]));

  @override
  Future<bool> verify(String alias, Uint8List data, Uint8List signature) =>
      _answer(['verify', alias, data, signature], true);

  @override
  Future<bool> isKeyExist(String alias) => _answer(['isKeyExist', alias], true);

  @override
  Future<void> deleteKey(String alias) => _answer(['deleteKey', alias], null);
}

void main() {
  final data = Uint8List.fromList([9]);
  late FakeEcApi api;
  late CryptoVaultEcKeyStore keyStore;

  setUp(() {
    api = FakeEcApi();
    keyStore = CryptoVaultEcKeyStoreDefault(api: api);
  });

  test('passes arguments and results through', () async {
    expect(await keyStore.generateKey('a'), [1]);
    expect(api.lastCall, ['generateKey', 'a', false, null]);
    await keyStore.generateKey(
      'a',
      options: const CryptoVaultEcKeyOptions(
        strongBoxBacked: true,
        userAuthenticationValiditySeconds: 30,
      ),
    );
    expect(api.lastCall, ['generateKey', 'a', true, 30]);
    expect(await keyStore.sign(alias: 'a', data: data), [4]);
    expect(
      await keyStore.verify(alias: 'a', data: data, signature: data),
      true,
    );
    expect(await keyStore.getPublicKey('a'), [2]);
    expect(
      await keyStore.deriveAesKey(alias: 'a', peerPublicKey: data, info: data),
      [3],
    );
    expect(api.lastCall, ['deriveAesKey', 'a', data, data, <int>[]]);
    expect(await keyStore.isKeyExist('a'), true);
    await keyStore.deleteKey('a');
    expect(api.lastCall, ['deleteKey', 'a']);
  });

  test('maps native errors', () async {
    api.error = PlatformException(code: 'KEY_NOT_FOUND');
    await expectLater(
      keyStore.getPublicKey('a'),
      throwsCode(CryptoVaultErrorCode.keyNotFound),
    );
    api.error = PlatformException(code: 'UNIMPLEMENTED');
    await expectLater(keyStore.generateKey('a'), throwsUnimplementedError);
  });
}
