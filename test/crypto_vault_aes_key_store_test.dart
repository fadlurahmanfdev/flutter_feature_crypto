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
  Future<EncryptedDataMessage> encrypt(
    String alias,
    Uint8List plainText,
    AesModeMessage mode,
  ) =>
      _answer(
        ['encrypt', alias, plainText, mode],
        EncryptedDataMessage(
          encryptedBytes: Uint8List.fromList([1, 2]),
          ivBytes: Uint8List.fromList([3]),
        ),
      );

  @override
  Future<Uint8List> decrypt(
    String alias,
    Uint8List encrypted,
    Uint8List iv,
    AesModeMessage mode,
  ) =>
      _answer(
        ['decrypt', alias, encrypted, iv, mode],
        Uint8List.fromList([9]),
      );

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
    expect(options.keySize, 256);
    expect(options.mode, AesModeMessage.gcm);
    expect(options.strongBoxBacked, false);
    expect(options.userAuthenticationValiditySeconds, isNull);
  });

  test('generateKey sends custom options', () async {
    await keyStore.generateKey(
      'notes',
      options: const CryptoVaultAesKeyOptions(
        keySize: 128,
        mode: CryptoVaultAesMode.cbc,
        strongBoxBacked: true,
        userAuthenticationValiditySeconds: 30,
      ),
    );

    final options = api.lastCall[2]! as AesKeyOptionsMessage;
    expect(options.keySize, 128);
    expect(options.mode, AesModeMessage.cbc);
    expect(options.strongBoxBacked, true);
    expect(options.userAuthenticationValiditySeconds, 30);
  });

  test('passes data through and maps the result', () async {
    final result = await keyStore.encrypt(
      alias: 'notes',
      plainText: Uint8List.fromList([7]),
      mode: CryptoVaultAesMode.cbc,
    );
    expect(api.lastCall.last, AesModeMessage.cbc);
    expect(result.encryptedBytes, [1, 2]);
    expect(result.ivBytes, [3]);

    final plain = await keyStore.decrypt(
      alias: 'notes',
      encrypted: result.encryptedBytes,
      iv: result.ivBytes,
    );
    expect(api.lastCall.last, AesModeMessage.gcm);
    expect(plain, [9]);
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
