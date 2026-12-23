import 'package:crypto_vault/crypto_vault.dart';
import 'package:crypto_vault/src/internal/crypto_vault_ecdh_hardware_key_default.dart';
import 'package:crypto_vault/src/platform/messages.g.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';

import '../crypto_vault_test_helpers.dart';

class FakeEcdhApi extends Fake implements EcdhHardwareKeyHostApi {
  PlatformException? error;
  List<Object?> lastCall = [];
  Uint8List? publicKey;

  Future<T> _answer<T>(List<Object?> call, T value) async {
    lastCall = call;
    final failure = error;
    if (failure != null) throw failure;
    return value;
  }

  Uint8List _bytes(int value) => Uint8List.fromList([value]);

  @override
  Future<Uint8List> generateKey(String alias, EcdhKeyOptionsMessage options) =>
      _answer(['generateKey', alias, options], _bytes(1));

  @override
  Future<Uint8List> getPublicKey(String alias) =>
      _answer(['getPublicKey', alias], publicKey ?? _bytes(2));

  @override
  Future<Uint8List> deriveAesKey(
    String alias,
    Uint8List peerPublicKey,
    Uint8List peerPoint,
    Uint8List info,
    Uint8List salt,
  ) =>
      _answer(['deriveAesKey', alias, peerPublicKey, peerPoint, info, salt],
          _bytes(3));

  @override
  Future<bool> isKeyExist(String alias) => _answer(['isKeyExist', alias], true);

  @override
  Future<void> deleteKey(String alias) => _answer(['deleteKey', alias], null);
}

void main() {
  final data = Uint8List.fromList([9]);
  final salt = Uint8List.fromList([7]);
  const strongBox = CryptoVaultEcdhKeyOptions(
    android: CryptoVaultEcdhAndroidKeyOptions(
      hardwareLevel: CryptoVaultAndroidHardwareLevel.strongBox,
    ),
  );
  late FakeEcdhApi api;
  late CryptoVaultEcdhHardwareKey hardwareKey;

  setUp(() {
    api = FakeEcdhApi();
    hardwareKey = CryptoVaultEcdhHardwareKeyDefault(api: api);
  });

  test('passes arguments and results through', () async {
    expect(await hardwareKey.generateKey('a', options: strongBox), [1]);
    expect(api.lastCall[1], 'a');
    expect(await hardwareKey.getPublicKey('a'), [2]);
    expect(
      await hardwareKey.deriveAesKey(
        alias: 'a',
        peerPublicKey: data,
        info: data,
        salt: salt,
      ),
      [3],
    );
    expect(api.lastCall, ['deriveAesKey', 'a', data, data, data, salt]);
    expect(await hardwareKey.isKeyExist('a'), true);
    await hardwareKey.deleteKey('a');
    expect(api.lastCall, ['deleteKey', 'a']);
  });

  test('sends strongBoxBacked for the strongBox level and no other value',
      () async {
    await hardwareKey.generateKey('a', options: strongBox);

    final options = api.lastCall[2]! as EcdhKeyOptionsMessage;
    expect(options.android.strongBoxBacked, true);
    expect(options.android.unlockedDeviceRequired, isNull);
    expect(options.android.userAuthenticationValiditySeconds, isNull);
  });

  test('sends the Android values the app gave', () async {
    await hardwareKey.generateKey(
      'a',
      options: const CryptoVaultEcdhKeyOptions(
        android: CryptoVaultEcdhAndroidKeyOptions(
          hardwareLevel: CryptoVaultAndroidHardwareLevel.strongBox,
          unlockedDeviceRequired: true,
          userAuthenticationValiditySeconds: 30,
        ),
      ),
    );

    final options = api.lastCall[2]! as EcdhKeyOptionsMessage;
    expect(options.android.unlockedDeviceRequired, true);
    expect(options.android.userAuthenticationValiditySeconds, 30);
  });

  test('the trustedEnvironment level fails before any native call', () async {
    await expectLater(
      hardwareKey.generateKey(
        'a',
        options: const CryptoVaultEcdhKeyOptions(
          android: CryptoVaultEcdhAndroidKeyOptions(
            hardwareLevel: CryptoVaultAndroidHardwareLevel.trustedEnvironment,
          ),
        ),
      ),
      throwsCode(CryptoVaultErrorCode.algorithmNotSupported),
    );
    expect(api.lastCall, isEmpty);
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

    await expectLater(
      hardwareKey.getPublicKey('a'),
      throwsUnimplementedError,
    );
  });

  test('writes the 65-byte point of iOS as X.509, and sends both forms',
      () async {
    final pair = await CryptoVaultEcdh().generateKey();
    final point = pair.publicKeyBytes.sublist(26);

    await hardwareKey.deriveAesKey(
      alias: 'a',
      peerPublicKey: pair.publicKeyBytes,
      info: data,
      salt: data,
    );

    expect(api.lastCall[2], pair.publicKeyBytes);
    expect(api.lastCall[3], point);
    api.publicKey = point;
    expect(await hardwareKey.getPublicKey('a'), pair.publicKeyBytes);
  });
}
