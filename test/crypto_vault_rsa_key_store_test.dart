import 'package:crypto_vault/crypto_vault.dart';
import 'package:crypto_vault/src/platform/messages.g.dart';
import 'package:crypto_vault/src/api/unknown/crypto_vault_rsa_key_store_default.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';

class FakeRsaApi extends Fake implements RsaKeyStoreHostApi {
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
  Future<Uint8List> generateKey(String alias, RsaKeyOptionsMessage options) =>
      _answer(['generateKey', alias, options], _bytes(1));

  @override
  Future<Uint8List> getPublicKey(String alias) =>
      _answer(['getPublicKey', alias], _bytes(2));

  @override
  Future<Uint8List> encrypt(
    String alias,
    Uint8List plainText,
    RsaEncryptionPaddingMessage padding,
  ) =>
      _answer(['encrypt', alias, plainText, padding], _bytes(3));

  @override
  Future<Uint8List> decrypt(
    String alias,
    Uint8List encrypted,
    RsaEncryptionPaddingMessage padding,
  ) =>
      _answer(['decrypt', alias, encrypted, padding], _bytes(4));

  @override
  Future<Uint8List> sign(
    String alias,
    Uint8List data,
    RsaSignaturePaddingMessage padding,
  ) =>
      _answer(['sign', alias, data, padding], _bytes(5));

  @override
  Future<bool> verify(
    String alias,
    Uint8List data,
    Uint8List signature,
    RsaSignaturePaddingMessage padding,
  ) =>
      _answer(['verify', alias, data, signature, padding], true);

  @override
  Future<bool> isKeyExist(String alias) => _answer(['isKeyExist', alias], true);

  @override
  Future<void> deleteKey(String alias) => _answer(['deleteKey', alias], null);
}

void main() {
  final data = Uint8List.fromList([9]);
  late FakeRsaApi api;
  late CryptoVaultRsaKeyStore keyStore;

  setUp(() {
    api = FakeRsaApi();
    keyStore = CryptoVaultRsaKeyStoreDefault(api: api);
  });

  test('generateKey sends the default options', () async {
    expect(await keyStore.generateKey('signing'), [1]);

    final options = api.lastCall[2]! as RsaKeyOptionsMessage;
    expect(options.keySize, 2048);
    expect(options.encryptionPadding, RsaEncryptionPaddingMessage.oaepSha256);
    expect(options.signaturePadding, RsaSignaturePaddingMessage.pss);
    expect(options.strongBoxBacked, false);
    expect(options.userAuthenticationValiditySeconds, isNull);
  });

  test('generateKey sends custom options', () async {
    await keyStore.generateKey(
      'signing',
      options: const CryptoVaultRsaKeyOptions(
        keySize: 4096,
        encryptionPadding: CryptoVaultRsaEncryptionPadding.pkcs1,
        signaturePadding: CryptoVaultRsaSignaturePadding.pkcs1,
        strongBoxBacked: true,
        userAuthenticationValiditySeconds: 30,
      ),
    );

    final options = api.lastCall[2]! as RsaKeyOptionsMessage;
    expect(options.keySize, 4096);
    expect(options.encryptionPadding, RsaEncryptionPaddingMessage.pkcs1);
    expect(options.signaturePadding, RsaSignaturePaddingMessage.pkcs1);
    expect(options.strongBoxBacked, true);
    expect(options.userAuthenticationValiditySeconds, 30);
  });

  test('passes data through', () async {
    expect(await keyStore.getPublicKey('a'), [2]);
    expect(await keyStore.encrypt(alias: 'a', plainText: data), [3]);
    expect(api.lastCall.last, RsaEncryptionPaddingMessage.oaepSha256);
    expect(
      await keyStore.decrypt(
        alias: 'a',
        encrypted: data,
        padding: CryptoVaultRsaEncryptionPadding.pkcs1,
      ),
      [4],
    );
    expect(api.lastCall.last, RsaEncryptionPaddingMessage.pkcs1);
    expect(await keyStore.sign(alias: 'a', data: data), [5]);
    expect(api.lastCall.last, RsaSignaturePaddingMessage.pss);
    expect(
      await keyStore.verify(alias: 'a', data: data, signature: data),
      true,
    );
    expect(await keyStore.isKeyExist('a'), true);
    await keyStore.deleteKey('a');
    expect(api.lastCall, ['deleteKey', 'a']);
  });

  test('maps native errors', () async {
    api.error = PlatformException(code: 'KEY_NOT_FOUND', message: 'none');
    await expectLater(
      keyStore.getPublicKey('a'),
      throwsA(
        isA<CryptoVaultException>().having(
          (e) => e.code,
          'code',
          CryptoVaultErrorCode.keyNotFound,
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
