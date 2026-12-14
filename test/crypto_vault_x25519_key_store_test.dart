import 'package:crypto_vault/crypto_vault.dart';
import 'package:crypto_vault/src/platform/messages.g.dart';
import 'package:crypto_vault/src/x25519/crypto_vault_x25519_key_store_default.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';

import 'crypto_vault_test_helpers.dart';

class FakeX25519Api extends Fake implements X25519KeyStoreHostApi {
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
    int? userAuthenticationValiditySeconds,
  ) =>
      _answer(
        ['generateKey', alias, userAuthenticationValiditySeconds],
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
  Future<bool> isKeyExist(String alias) => _answer(['isKeyExist', alias], true);

  @override
  Future<void> deleteKey(String alias) => _answer(['deleteKey', alias], null);
}

void main() {
  final data = Uint8List.fromList([9]);
  late FakeX25519Api api;
  late CryptoVaultX25519KeyStore keyStore;

  setUp(() {
    api = FakeX25519Api();
    keyStore = CryptoVaultX25519KeyStoreDefault(api: api);
  });

  test('passes arguments and results through', () async {
    expect(await keyStore.generateKey('a'), [1]);
    expect(api.lastCall, ['generateKey', 'a', null]);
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
