import 'package:crypto_vault/crypto_vault.dart';
import 'package:crypto_vault/src/ed25519/crypto_vault_ed25519_key_store_default.dart';
import 'package:crypto_vault/src/platform/messages.g.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';

class FakeEd25519Api extends Fake implements Ed25519KeyStoreHostApi {
  PlatformException? error;
  List<Object?> lastCall = [];

  Future<T> _answer<T>(List<Object?> call, T value) async {
    lastCall = call;
    final failure = error;
    if (failure != null) throw failure;
    return value;
  }

  Uint8List _bytes(int value) => Uint8List.fromList([value]);

  @override
  Future<Uint8List> generateKey(
    String alias,
    int? userAuthenticationValiditySeconds,
  ) =>
      _answer(
        ['generateKey', alias, userAuthenticationValiditySeconds],
        _bytes(1),
      );

  @override
  Future<Uint8List> getPublicKey(String alias) =>
      _answer(['getPublicKey', alias], _bytes(2));

  @override
  Future<Uint8List> sign(String alias, Uint8List data) =>
      _answer(['sign', alias, data], _bytes(3));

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
  late FakeEd25519Api api;
  late CryptoVaultEd25519KeyStore keyStore;

  setUp(() {
    api = FakeEd25519Api();
    keyStore = CryptoVaultEd25519KeyStoreDefault(api: api);
  });

  test('passes arguments and results through', () async {
    expect(await keyStore.generateKey('a'), [1]);
    expect(api.lastCall, ['generateKey', 'a', null]);
    await keyStore.generateKey('a', userAuthenticationValiditySeconds: 30);
    expect(api.lastCall, ['generateKey', 'a', 30]);
    expect(await keyStore.getPublicKey('a'), [2]);
    expect(await keyStore.sign(alias: 'a', data: data), [3]);
    expect(
      await keyStore.verify(alias: 'a', data: data, signature: data),
      true,
    );
    expect(await keyStore.isKeyExist('a'), true);
    await keyStore.deleteKey('a');
    expect(api.lastCall, ['deleteKey', 'a']);
  });

  test('maps native errors', () async {
    api.error = PlatformException(code: 'ALGORITHM_NOT_SUPPORTED');
    await expectLater(
      keyStore.generateKey('a'),
      throwsA(
        isA<CryptoVaultException>().having(
          (e) => e.code,
          'code',
          CryptoVaultErrorCode.algorithmNotSupported,
        ),
      ),
    );

    api.error = PlatformException(code: 'UNIMPLEMENTED');
    await expectLater(
      keyStore.sign(alias: 'a', data: data),
      throwsUnimplementedError,
    );
  });
}
