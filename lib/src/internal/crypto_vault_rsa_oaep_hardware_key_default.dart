import 'dart:typed_data';

import 'package:crypto_vault/src/api/encryption/crypto_vault_rsa_oaep_hardware_key.dart';
import 'package:crypto_vault/src/config/crypto_vault_rsa_key_options.dart';
import 'package:crypto_vault/src/internal/crypto_vault_rsa_common.dart';
import 'package:crypto_vault/src/internal/crypto_vault_rsa_key_codec.dart';
import 'package:crypto_vault/src/platform/crypto_vault_platform_call.dart';
import 'package:crypto_vault/src/platform/messages.g.dart';

class CryptoVaultRsaOaepHardwareKeyDefault
    implements CryptoVaultRsaOaepHardwareKey {
  final RsaOaepHardwareKeyHostApi _api;
  final String? _iosService;

  CryptoVaultRsaOaepHardwareKeyDefault(
      {RsaOaepHardwareKeyHostApi? api, String? iosService})
      : _iosService = iosService,
        _api = api ?? RsaOaepHardwareKeyHostApi();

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
  Future<Uint8List> encrypt({
    required String identifier,
    required Uint8List plainText,
  }) async =>
      rsaOaepEncrypt(await getPublicKey(identifier), plainText);

  @override
  Future<Uint8List> decrypt({
    required String identifier,
    required Uint8List encrypted,
  }) =>
      platformCall(() => _api.decrypt(identifier, _iosService, encrypted));
}
