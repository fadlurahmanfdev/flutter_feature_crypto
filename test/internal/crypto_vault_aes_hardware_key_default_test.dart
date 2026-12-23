import 'package:crypto_vault/crypto_vault.dart';
import 'package:crypto_vault/src/platform/messages.g.dart';
import 'package:crypto_vault/src/internal/crypto_vault_aes_hardware_key_default.dart';
import 'package:crypto_vault/src/internal/crypto_vault_key_manager_default.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';

class FakeAesApi extends Fake implements AesHardwareKeyHostApi {
  PlatformException? error;
  List<Object?> lastCall = [];

  @override
  Future<void> generateKey(
      String alias, String? iosService, AesKeyOptionsMessage options) async {
    lastCall = ['generateKey', alias, options];
    final failure = error;
    if (failure != null) throw failure;
  }

  @override
  Future<Uint8List> encrypt(
    String identifier,
    String? iosService,
    Uint8List plainText,
    Uint8List aad,
  ) async {
    lastCall = ['encrypt', identifier, plainText, aad];
    return Uint8List.fromList([1, 2]);
  }

  @override
  Future<Uint8List> decrypt(
    String identifier,
    String? iosService,
    Uint8List payload,
    Uint8List aad,
  ) async {
    lastCall = ['decrypt', identifier, payload, aad];
    return Uint8List.fromList([9]);
  }
}

class FakeKeyManagerApi extends Fake implements KeyManagerHostApi {
  @override
  Future<bool> isHardwareKeySupported() async => true;

  @override
  Future<KeyProtectionLevelMessage> getKeyProtectionLevel(
          String identifier) async =>
      KeyProtectionLevelMessage.strongBox;
}

const _options = CryptoVaultAesKeyOptions(
  android: CryptoVaultAesAndroidKeyOptions(
    hardwareLevel: CryptoVaultAndroidHardwareLevel.strongBox,
  ),
);

void main() {
  late FakeAesApi api;
  late CryptoVaultAesHardwareKey keyStore;

  setUp(() {
    api = FakeAesApi();
    keyStore = CryptoVaultAesHardwareKeyDefault(api: api);
  });

  test('generateKey sends only the Android values the app gave', () async {
    await keyStore.generateKey('notes', options: _options);

    final options = api.lastCall[2]! as AesKeyOptionsMessage;
    expect(api.lastCall[1], 'notes');
    expect(options.android.strongBoxBacked, true);
    expect(options.android.unlockedDeviceRequired, isNull);
    expect(options.android.userAuthenticationValiditySeconds, isNull);
  });

  test('generateKey passes Android settings through', () async {
    await keyStore.generateKey(
      'notes',
      options: const CryptoVaultAesKeyOptions(
        android: CryptoVaultAesAndroidKeyOptions(
          hardwareLevel: CryptoVaultAndroidHardwareLevel.strongBox,
          unlockedDeviceRequired: true,
          userAuthenticationValiditySeconds: 30,
        ),
      ),
    );

    final options = api.lastCall[2]! as AesKeyOptionsMessage;
    expect(options.android.unlockedDeviceRequired, true);
    expect(options.android.userAuthenticationValiditySeconds, 30);
  });

  test('encrypt and decrypt pass their values through', () async {
    final plain = Uint8List.fromList([7]);
    final aad = Uint8List.fromList([4, 5]);

    final payload =
        await keyStore.encrypt(identifier: 'notes', plainText: plain, aad: aad);

    expect(api.lastCall, ['encrypt', 'notes', plain, aad]);
    expect(payload, [1, 2]);

    final plain2 =
        await keyStore.decrypt(identifier: 'notes', payload: payload, aad: aad);
    expect(api.lastCall, ['decrypt', 'notes', payload, aad]);
    expect(plain2, [9]);
  });

  test('trustedEnvironment is not available yet', () async {
    await expectLater(
      keyStore.generateKey(
        'notes',
        options: const CryptoVaultAesKeyOptions(
          android: CryptoVaultAesAndroidKeyOptions(
            hardwareLevel: CryptoVaultAndroidHardwareLevel.trustedEnvironment,
          ),
        ),
      ),
      throwsA(
        isA<CryptoVaultException>().having(
          (e) => e.code,
          'code',
          CryptoVaultErrorCode.algorithmNotSupported,
        ),
      ),
    );
    expect(api.lastCall, isEmpty);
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
        keyStore.generateKey('notes', options: _options),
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
      keyStore.generateKey('notes', options: _options),
      throwsUnimplementedError,
    );
  });

  test('key manager returns StrongBox support', () async {
    final manager = CryptoVaultKeyManagerDefault(api: FakeKeyManagerApi());

    expect(await manager.isHardwareKeySupported(), true);
    expect(
      await manager.getKeyProtectionLevel('a'),
      CryptoVaultKeyProtectionLevel.strongBox,
    );
  });
}
