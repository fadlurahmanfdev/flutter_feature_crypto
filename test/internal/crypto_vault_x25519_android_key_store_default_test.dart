import 'package:crypto_vault/crypto_vault.dart';
import 'package:crypto_vault/src/internal/crypto_vault_x25519_android_key_store_default.dart';
import 'package:crypto_vault/src/platform/messages.g.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';

import '../crypto_vault_test_helpers.dart';

class FakeX25519Api extends Fake implements X25519AndroidKeyStoreHostApi {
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
    AndroidX25519KeyOptionsMessage options,
  ) =>
      _answer(['generateKey', alias, options], _bytes(1));

  @override
  Future<Uint8List> getPublicKey(String alias) =>
      _answer(['getPublicKey', alias], _bytes(2));

  @override
  Future<Uint8List> deriveAesKey(
    String alias,
    Uint8List peerPublicKey,
    Uint8List info,
    Uint8List salt,
  ) =>
      _answer(['deriveAesKey', alias, peerPublicKey, info, salt], _bytes(3));

  @override
  Future<bool> isKeyExist(String alias) => _answer(['isKeyExist', alias], true);

  @override
  Future<void> deleteKey(String alias) => _answer(['deleteKey', alias], null);
}

void main() {
  final data = Uint8List.fromList([9]);
  final salt = Uint8List.fromList([7]);
  late FakeX25519Api api;
  late CryptoVaultX25519AndroidKeyStore keyStore;

  setUp(() {
    api = FakeX25519Api();
    keyStore = CryptoVaultX25519AndroidKeyStoreDefault(api: api);
  });

  test('passes arguments and results through', () async {
    expect(await keyStore.generateKey('a'), [1]);
    expect(await keyStore.getPublicKey('a'), [2]);
    expect(
      await keyStore.deriveAesKey(
        alias: 'a',
        peerPublicKey: data,
        info: data,
        salt: salt,
      ),
      [3],
    );
    expect(api.lastCall, ['deriveAesKey', 'a', data, data, salt]);
    expect(await keyStore.isKeyExist('a'), true);
    await keyStore.deleteKey('a');
    expect(api.lastCall, ['deleteKey', 'a']);
  });

  test('sends no Android value the app did not give', () async {
    await keyStore.generateKey('a');

    final options = api.lastCall[2]! as AndroidX25519KeyOptionsMessage;
    expect(options.unlockedDeviceRequired, isNull);
    expect(options.userAuthenticationValiditySeconds, isNull);
  });

  test('sends the Android values the app gave', () async {
    await keyStore.generateKey(
      'a',
      options: const CryptoVaultX25519AndroidKeyOptions(
        unlockedDeviceRequired: true,
        userAuthenticationValiditySeconds: 30,
      ),
    );

    final options = api.lastCall[2]! as AndroidX25519KeyOptionsMessage;
    expect(options.unlockedDeviceRequired, true);
    expect(options.userAuthenticationValiditySeconds, 30);
  });

  test('maps every error code of the table', () async {
    const codes = {
      'KEY_NOT_FOUND': CryptoVaultErrorCode.keyNotFound,
      'KEY_ALREADY_EXISTS': CryptoVaultErrorCode.keyAlreadyExists,
      'KEY_PERMANENTLY_INVALIDATED':
          CryptoVaultErrorCode.keyPermanentlyInvalidated,
      'ALGORITHM_NOT_SUPPORTED': CryptoVaultErrorCode.algorithmNotSupported,
      'STRONG_BOX_NOT_SUPPORTED': CryptoVaultErrorCode.strongBoxNotSupported,
      'KEY_TYPE_MISMATCH': CryptoVaultErrorCode.keyTypeMismatch,
      'INVALID_KEY': CryptoVaultErrorCode.invalidKey,
      'INVALID_ARGUMENT': CryptoVaultErrorCode.invalidArgument,
      'INVALID_KEY_ALIAS': CryptoVaultErrorCode.invalidKeyAlias,
      'USER_NOT_AUTHENTICATED': CryptoVaultErrorCode.userNotAuthenticated,
    };
    for (final entry in codes.entries) {
      api.error = PlatformException(code: entry.key);
      await expectLater(
        keyStore.deriveAesKey(
          alias: 'a',
          peerPublicKey: data,
          info: data,
          salt: salt,
        ),
        throwsCode(entry.value),
        reason: entry.key,
      );
    }
  });

  test('turns UNIMPLEMENTED into UnimplementedError', () async {
    api.error = PlatformException(code: 'UNIMPLEMENTED');

    await expectLater(keyStore.getPublicKey('a'), throwsUnimplementedError);
  });
}
