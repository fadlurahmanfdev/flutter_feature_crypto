import 'dart:typed_data';

import 'package:crypto_vault/src/api/signing/crypto_vault_ecdsa_hardware_key.dart';
import 'package:crypto_vault/src/config/crypto_vault_android_hardware_level.dart';
import 'package:crypto_vault/src/config/crypto_vault_ecdsa_key_options.dart';
import 'package:crypto_vault/src/core/crypto_vault_error_code.dart';
import 'package:crypto_vault/src/core/crypto_vault_exception.dart';
import 'package:crypto_vault/src/internal/crypto_vault_ec_key_codec.dart';
import 'package:crypto_vault/src/internal/crypto_vault_ecdsa_default.dart';
import 'package:crypto_vault/src/platform/crypto_vault_platform_call.dart';
import 'package:crypto_vault/src/platform/messages.g.dart';

class CryptoVaultEcdsaHardwareKeyDefault
    implements CryptoVaultEcdsaHardwareKey {
  final EcdsaHardwareKeyHostApi _api;

  CryptoVaultEcdsaHardwareKeyDefault({EcdsaHardwareKeyHostApi? api})
      : _api = api ?? EcdsaHardwareKeyHostApi();

  @override
  Future<Uint8List> generateKey(
    String identifier, {
    required CryptoVaultEcdsaKeyOptions options,
  }) async {
    final android = options.android;
    // The Android library cannot enforce this level yet (D12).
    if (android.hardwareLevel ==
        CryptoVaultAndroidHardwareLevel.trustedEnvironment) {
      throw const CryptoVaultException(
        code: CryptoVaultErrorCode.algorithmNotSupported,
        message: 'The trustedEnvironment level is not available yet. '
            'Use strongBox.',
      );
    }
    final publicKey = await platformCall(
      () => _api.generateKey(
        identifier,
        EcdsaKeyOptionsMessage(
          android: AndroidEcdsaKeyOptionsMessage(
            strongBoxBacked: true,
            unlockedDeviceRequired: android.unlockedDeviceRequired,
            userAuthenticationValiditySeconds:
                android.userAuthenticationValiditySeconds,
          ),
        ),
      ),
    );
    return CryptoVaultEcKeyCodec.toSubjectPublicKeyInfo(publicKey);
  }

  @override
  Future<Uint8List> getPublicKey(String identifier) async =>
      CryptoVaultEcKeyCodec.toSubjectPublicKeyInfo(
        await platformCall(() => _api.getPublicKey(identifier)),
      );

  @override
  Future<Uint8List> sign({
    required String identifier,
    required Uint8List data,
  }) async =>
      CryptoVaultEcKeyCodec.toRawSignature(
        await platformCall(() => _api.sign(identifier, data)),
      );

  @override
  Future<bool> verify({
    required String identifier,
    required Uint8List data,
    required Uint8List signature,
  }) async =>
      CryptoVaultEcdsaDefault().verify(
        publicKey: await getPublicKey(identifier),
        data: data,
        signature: signature,
      );

  @override
  Future<bool> isKeyExist(String identifier) =>
      platformCall(() => _api.isKeyExist(identifier));

  @override
  Future<void> deleteKey(String identifier) =>
      platformCall(() => _api.deleteKey(identifier));
}
