import 'dart:typed_data';

import 'package:crypto_vault/src/api/signing/crypto_vault_rsa_pss_hardware_key.dart';
import 'package:crypto_vault/src/config/crypto_vault_rsa_key_options.dart';
import 'package:crypto_vault/src/internal/crypto_vault_rsa_common.dart';
import 'package:crypto_vault/src/internal/crypto_vault_rsa_key_codec.dart';
import 'package:crypto_vault/src/platform/crypto_vault_platform_call.dart';
import 'package:crypto_vault/src/platform/messages.g.dart';

class CryptoVaultRsaPssHardwareKeyDefault
    implements CryptoVaultRsaPssHardwareKey {
  final RsaPssHardwareKeyHostApi _api;
  final String? _iosService;

  CryptoVaultRsaPssHardwareKeyDefault(
      {RsaPssHardwareKeyHostApi? api, String? iosService})
      : _iosService = iosService,
        _api = api ?? RsaPssHardwareKeyHostApi();

  @override
  Future<Uint8List> generateKey(
    String identifier, {
    CryptoVaultRsaKeyOptions options = const CryptoVaultRsaKeyOptions(),
  }) async {
    final publicKey = await platformCall(
      () => _api.generateKey(
          identifier, _iosService, rsaKeyOptionsMessage(options)),
    );
    // iOS answers in PKCS#1, Android in X.509.
    return CryptoVaultRsaKeyCodec.toSubjectPublicKeyInfo(publicKey);
  }

  @override
  Future<Uint8List> getPublicKey(String identifier) async =>
      CryptoVaultRsaKeyCodec.toSubjectPublicKeyInfo(
        await platformCall(() => _api.getPublicKey(identifier, _iosService)),
      );

  @override
  Future<Uint8List> sign({
    required String identifier,
    required Uint8List data,
  }) =>
      platformCall(() => _api.sign(identifier, _iosService, data));

  @override
  Future<bool> verify({
    required String identifier,
    required Uint8List data,
    required Uint8List signature,
  }) async =>
      rsaPssVerify(await getPublicKey(identifier), data, signature);
}
