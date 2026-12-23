import 'dart:convert';

import 'package:crypto_vault/crypto_vault.dart';
import 'package:crypto_vault/src/internal/crypto_vault_ecdsa_hardware_key_default.dart';
import 'package:crypto_vault/src/platform/messages.g.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:pointycastle/asn1.dart';

import '../crypto_vault_test_helpers.dart';

// Plays iOS: a 65-byte public key and DER signatures, made with a software key.
class FakeIosApi extends Fake implements EcdsaHardwareKeyHostApi {
  FakeIosApi(this.keyPair);

  final CryptoVaultKeyPair keyPair;
  int generated = 0;

  @override
  Future<Uint8List> generateKey(
    String identifier,
    EcdsaKeyOptionsMessage options,
  ) {
    generated++;
    return getPublicKey(identifier);
  }

  @override
  Future<Uint8List> getPublicKey(String identifier) async =>
      keyPair.publicKeyBytes.sublist(26);

  @override
  Future<Uint8List> sign(String identifier, Uint8List data) async {
    final raw = await CryptoVaultEcdsa()
        .sign(privateKey: keyPair.privateKeyBytes, data: data);
    BigInt number(Uint8List bytes) => bytes.fold(
          BigInt.zero,
          (value, byte) => (value << 8) | BigInt.from(byte),
        );
    return ASN1Sequence(elements: [
      ASN1Integer(number(raw.sublist(0, 32))),
      ASN1Integer(number(raw.sublist(32))),
    ]).encode();
  }

  @override
  Future<bool> isKeyExist(String identifier) async =>
      throw PlatformException(code: 'KEY_NOT_FOUND');
}

void main() {
  final data = utf8.encode('data');
  late FakeIosApi api;
  late CryptoVaultKeyPair keyPair;
  late CryptoVaultEcdsaHardwareKey hardwareKey;

  setUp(() async {
    keyPair = await CryptoVaultEcdsa().generateKey();
    api = FakeIosApi(keyPair);
    hardwareKey = CryptoVaultEcdsaHardwareKeyDefault(api: api);
  });

  CryptoVaultEcdsaKeyOptions options(CryptoVaultAndroidHardwareLevel level) =>
      CryptoVaultEcdsaKeyOptions(
        android: CryptoVaultEcdsaAndroidKeyOptions(hardwareLevel: level),
      );

  test('gives the iOS answers the same forms as Android', () async {
    expect(
      await hardwareKey.generateKey(
        'id',
        options: options(CryptoVaultAndroidHardwareLevel.strongBox),
      ),
      keyPair.publicKeyBytes,
    );
    final signature = await hardwareKey.sign(identifier: 'id', data: data);
    expect(signature, hasLength(64));
    expect(
      await hardwareKey.verify(
        identifier: 'id',
        data: data,
        signature: signature,
      ),
      true,
    );
  });

  test('the trustedEnvironment level fails before any native call', () async {
    await expectLater(
      hardwareKey.generateKey(
        'id',
        options: options(CryptoVaultAndroidHardwareLevel.trustedEnvironment),
      ),
      throwsCode(CryptoVaultErrorCode.algorithmNotSupported),
    );
    expect(api.generated, 0);
  });

  test('maps a native error', () async {
    await expectLater(
      hardwareKey.isKeyExist('id'),
      throwsCode(CryptoVaultErrorCode.keyNotFound),
    );
  });
}
