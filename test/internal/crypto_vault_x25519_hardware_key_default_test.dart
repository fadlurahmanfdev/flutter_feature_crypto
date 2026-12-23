import 'package:crypto_vault/crypto_vault.dart';
import 'package:crypto_vault/src/internal/crypto_vault_x25519_hardware_key_default.dart';
import 'package:crypto_vault/src/platform/messages.g.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';

import '../crypto_vault_test_helpers.dart';

class FakeX25519Api extends Fake implements X25519HardwareKeyHostApi {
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
    String identifier,
    X25519KeyOptionsMessage options,
  ) =>
      _answer(['generateKey', identifier, options], _bytes(1));

  @override
  Future<Uint8List> getPublicKey(String identifier) =>
      _answer(['getPublicKey', identifier], _bytes(2));

  @override
  Future<Uint8List> deriveAesKey(
    String identifier,
    Uint8List peerPublicKey,
    Uint8List info,
    Uint8List salt,
  ) =>
      _answer(
          ['deriveAesKey', identifier, peerPublicKey, info, salt], _bytes(3));

  @override
  Future<bool> isKeyExist(String identifier) =>
      _answer(['isKeyExist', identifier], true);

  @override
  Future<void> deleteKey(String identifier) =>
      _answer(['deleteKey', identifier], null);
}

void main() {
  final data = Uint8List.fromList([9]);
  final salt = Uint8List.fromList([7]);
  late FakeX25519Api api;
  late CryptoVaultX25519HardwareKey hardwareKey;

  setUp(() {
    api = FakeX25519Api();
    hardwareKey = CryptoVaultX25519HardwareKeyDefault(api: api);
  });

  test('passes arguments and results through', () async {
    expect(await hardwareKey.generateKey('a'), [1]);
    expect(await hardwareKey.getPublicKey('a'), [2]);
    expect(
      await hardwareKey.deriveAesKey(
        identifier: 'a',
        peerPublicKey: data,
        info: data,
        salt: salt,
      ),
      [3],
    );
    expect(api.lastCall, ['deriveAesKey', 'a', data, data, salt]);
    expect(await hardwareKey.isKeyExist('a'), true);
    await hardwareKey.deleteKey('a');
    expect(api.lastCall, ['deleteKey', 'a']);
  });

  test('sends no Android value the app did not give', () async {
    await hardwareKey.generateKey('a');

    final options = (api.lastCall[2]! as X25519KeyOptionsMessage).android;
    expect(options.unlockedDeviceRequired, isNull);
    expect(options.userAuthenticationValiditySeconds, isNull);
  });

  test('sends the Android values the app gave', () async {
    await hardwareKey.generateKey(
      'a',
      options: const CryptoVaultX25519KeyOptions(
        android: CryptoVaultX25519AndroidKeyOptions(
          unlockedDeviceRequired: true,
          userAuthenticationValiditySeconds: 30,
        ),
      ),
    );

    final options = (api.lastCall[2]! as X25519KeyOptionsMessage).android;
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
        hardwareKey.deriveAesKey(
          identifier: 'a',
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

    await expectLater(hardwareKey.getPublicKey('a'), throwsUnimplementedError);
  });
}
