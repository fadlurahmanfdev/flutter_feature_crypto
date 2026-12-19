import 'package:crypto_vault/crypto_vault.dart';
import 'package:crypto_vault/src/platform/messages.g.dart';
import 'package:crypto_vault/src/aes/crypto_vault_aes_key_store_default.dart';
import 'package:crypto_vault/src/key_manager/crypto_vault_key_manager_default.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';

class FakeAesApi extends Fake implements AesKeyStoreHostApi {
  PlatformException? error;
  List<Object?> lastCall = [];

  Future<T> _answer<T>(List<Object?> call, T value) async {
    lastCall = call;
    final failure = error;
    if (failure != null) throw failure;
    return value;
  }

  @override
  Future<void> generateKey(String alias, AesKeyOptionsMessage options) =>
      _answer(['generateKey', alias, options], null);

  @override
  Future<Uint8List> encrypt(
    String alias,
    Uint8List plainText,
    Uint8List aad,
  ) =>
      _answer(['encrypt', alias, plainText, aad], Uint8List.fromList([1, 2]));

  @override
  Future<Uint8List> decrypt(
    String alias,
    Uint8List payload,
    Uint8List aad,
  ) =>
      _answer(['decrypt', alias, payload, aad], Uint8List.fromList([9]));

  @override
  Future<bool> isKeyExist(String alias) => _answer(['isKeyExist', alias], true);

  @override
  Future<void> deleteKey(String alias) => _answer(['deleteKey', alias], null);
}

class FakeKeyManagerApi extends Fake implements KeyManagerHostApi {
  @override
  Future<bool> isStrongBoxSupported() async => true;
}

void main() {
  late FakeAesApi api;
  late CryptoVaultAesKeyStore keyStore;

  setUp(() {
    api = FakeAesApi();
    keyStore = CryptoVaultAesKeyStoreDefault(api: api);
  });

  test('generateKey sends the default options', () async {
    await keyStore.generateKey('notes');

    final options = api.lastCall[2]! as AesKeyOptionsMessage;
    expect(api.lastCall[1], 'notes');
    expect(options.userAuthenticationValiditySeconds, isNull);
    expect(options.android.strongBoxBacked, false);
    expect(options.android.unlockedDeviceRequired, false);
    expect(options.ios.invalidateOnBiometryChange, false);
  });

  test('generateKey keeps shared and platform options apart', () async {
    await keyStore.generateKey(
      'notes',
      options: const CryptoVaultAesKeyOptions(
        userAuthenticationValiditySeconds: 30,
        android: CryptoVaultAesAndroidKeyOptions(
          strongBoxBacked: true,
          unlockedDeviceRequired: true,
        ),
        ios: CryptoVaultAesIosKeyOptions(invalidateOnBiometryChange: true),
      ),
    );

    final options = api.lastCall[2]! as AesKeyOptionsMessage;
    expect(options.userAuthenticationValiditySeconds, 30);
    expect(options.android.strongBoxBacked, true);
    expect(options.android.unlockedDeviceRequired, true);
    expect(options.ios.invalidateOnBiometryChange, true);
  });

  test('passes data through', () async {
    final plain = Uint8List.fromList([7]);
    final aad = Uint8List.fromList([4, 5]);

    final payload =
        await keyStore.encrypt(alias: 'notes', plainText: plain, aad: aad);
    expect(api.lastCall, ['encrypt', 'notes', plain, aad]);
    expect(payload, [1, 2]);

    final result =
        await keyStore.decrypt(alias: 'notes', payload: payload, aad: aad);
    expect(api.lastCall, ['decrypt', 'notes', payload, aad]);
    expect(result, [9]);
    expect(await keyStore.isKeyExist('notes'), true);
    await keyStore.deleteKey('notes');
    expect(api.lastCall, ['deleteKey', 'notes']);
  });

  test('maps every native error code', () async {
    const codes = {
      'STRONG_BOX_NOT_SUPPORTED': CryptoVaultErrorCode.strongBoxNotSupported,
      'INVALID_KEY_SIZE': CryptoVaultErrorCode.invalidKeySize,
      'INVALID_KEY_ALIAS': CryptoVaultErrorCode.invalidKeyAlias,
      'INVALID_KEY': CryptoVaultErrorCode.invalidKey,
      'INVALID_ARGUMENT': CryptoVaultErrorCode.invalidArgument,
      'KEY_PERMANENTLY_INVALIDATED':
          CryptoVaultErrorCode.keyPermanentlyInvalidated,
      'USER_NOT_AUTHENTICATED': CryptoVaultErrorCode.userNotAuthenticated,
      'INTEGRITY_CHECK_FAILED': CryptoVaultErrorCode.integrityCheckFailed,
      'KEY_ALREADY_EXISTS': CryptoVaultErrorCode.keyAlreadyExists,
      'KEY_TYPE_MISMATCH': CryptoVaultErrorCode.keyTypeMismatch,
      'KEY_NOT_FOUND': CryptoVaultErrorCode.keyNotFound,
      'ALGORITHM_NOT_SUPPORTED': CryptoVaultErrorCode.algorithmNotSupported,
      'UNKNOWN': CryptoVaultErrorCode.unknown,
      'channel-error': CryptoVaultErrorCode.unknown,
    };

    for (final entry in codes.entries) {
      api.error = PlatformException(code: entry.key, message: 'failed');
      await expectLater(
        keyStore.isKeyExist('notes'),
        throwsA(
          isA<CryptoVaultException>()
              .having((e) => e.code, 'code', entry.value)
              .having((e) => e.message, 'message', 'failed'),
        ),
      );
    }
  });

  test('turns UNIMPLEMENTED into UnimplementedError', () async {
    api.error = PlatformException(code: 'UNIMPLEMENTED');

    await expectLater(
      keyStore.generateKey('notes'),
      throwsUnimplementedError,
    );
  });

  test('key manager returns StrongBox support', () async {
    final manager = CryptoVaultKeyManagerDefault(api: FakeKeyManagerApi());

    expect(await manager.isStrongBoxSupported(), true);
  });
}
