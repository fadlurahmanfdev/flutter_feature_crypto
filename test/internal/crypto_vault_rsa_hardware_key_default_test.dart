import 'dart:convert';

import 'package:crypto_vault/crypto_vault.dart';
import 'package:crypto_vault/src/internal/crypto_vault_rsa_key_codec.dart';
import 'package:crypto_vault/src/internal/crypto_vault_rsa_oaep_hardware_key_default.dart';
import 'package:crypto_vault/src/internal/crypto_vault_rsa_pss_hardware_key_default.dart';
import 'package:crypto_vault/src/platform/messages.g.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';

// Plays the platform with a software key.
class FakeOaepApi extends Fake implements RsaOaepHardwareKeyHostApi {
  FakeOaepApi(this.keyPair, this.publicKey);

  final CryptoVaultKeyPair keyPair;
  final Uint8List publicKey;

  @override
  Future<Uint8List> getPublicKey(String identifier, String? iosService) async =>
      publicKey;

  @override
  Future<Uint8List> decrypt(
          String identifier, String? iosService, Uint8List encrypted) =>
      CryptoVaultRsaOaep().decrypt(
        privateKey: keyPair.privateKeyBytes,
        encrypted: encrypted,
      );
}

class FakePssApi extends Fake implements RsaPssHardwareKeyHostApi {
  FakePssApi(this.keyPair);

  final CryptoVaultKeyPair keyPair;
  RsaKeyOptionsMessage? options;

  @override
  Future<Uint8List> generateKey(
      String identifier, String? iosService, RsaKeyOptionsMessage o) {
    options = o;
    return getPublicKey(identifier, iosService);
  }

  @override
  Future<Uint8List> getPublicKey(String identifier, String? iosService) async =>
      keyPair.publicKeyBytes;

  @override
  Future<Uint8List> sign(
          String identifier, String? iosService, Uint8List data) =>
      CryptoVaultRsaPss().sign(privateKey: keyPair.privateKeyBytes, data: data);
}

class MissingKeyApi extends Fake implements RsaPssHardwareKeyHostApi {
  @override
  Future<Uint8List> getPublicKey(String identifier, String? iosService) async =>
      throw PlatformException(code: 'KEY_NOT_FOUND');
}

void main() {
  final data = utf8.encode('Plain Text RSA');
  late CryptoVaultKeyPair keyPair;

  setUpAll(
    () async => keyPair = await CryptoVaultRsaPss().generateKey(),
  );

  test('encrypts with a PKCS#1 public key, as iOS returns it', () async {
    final key = CryptoVaultRsaKeyCodec.decodePublicKey(keyPair.publicKeyBytes);
    // SEQUENCE { INTEGER n, INTEGER e } starts 24 bytes into the X.509 form.
    final pkcs1 = keyPair.publicKeyBytes.sublist(24);
    final oaep = CryptoVaultRsaOaepHardwareKeyDefault(
      api: FakeOaepApi(keyPair, pkcs1),
    );

    expect(key.publicExponent, BigInt.from(65537));
    expect(await oaep.getPublicKey('id'), keyPair.publicKeyBytes);
    final encrypted = await oaep.encrypt(identifier: 'id', plainText: data);
    expect(
      await oaep.decrypt(identifier: 'id', encrypted: encrypted),
      data,
    );
  });

  test('signs on the platform and verifies in Dart', () async {
    final api = FakePssApi(keyPair);
    final pss = CryptoVaultRsaPssHardwareKeyDefault(api: api);

    expect(await pss.generateKey('id'), keyPair.publicKeyBytes);
    expect(api.options!.android.strongBoxBacked, null);
    final signature = await pss.sign(identifier: 'id', data: data);
    expect(
      await pss.verify(identifier: 'id', data: data, signature: signature),
      true,
    );
    expect(
      await pss.verify(
        identifier: 'id',
        data: utf8.encode('other'),
        signature: signature,
      ),
      false,
    );
  });

  test('reports an identifier that does not exist', () async {
    await expectLater(
      CryptoVaultRsaPssHardwareKeyDefault(api: MissingKeyApi())
          .getPublicKey('id'),
      throwsA(
        isA<CryptoVaultException>().having(
          (e) => e.code,
          'code',
          CryptoVaultErrorCode.keyNotFound,
        ),
      ),
    );
  });
}
