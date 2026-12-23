import 'dart:typed_data';

import 'package:crypto_vault/src/api/encryption/crypto_vault_aes_hardware_key.dart';
import 'package:crypto_vault/src/config/crypto_vault_aes_key_options.dart';
import 'package:crypto_vault/src/config/crypto_vault_android_hardware_level.dart';
import 'package:crypto_vault/src/core/crypto_vault_error_code.dart';
import 'package:crypto_vault/src/core/crypto_vault_exception.dart';
import 'package:crypto_vault/src/platform/crypto_vault_platform_call.dart';
import 'package:crypto_vault/src/platform/messages.g.dart';

class CryptoVaultAesHardwareKeyDefault implements CryptoVaultAesHardwareKey {
  final AesHardwareKeyHostApi _api;
  final String? _iosService;

  CryptoVaultAesHardwareKeyDefault(
      {AesHardwareKeyHostApi? api, String? iosService})
      : _iosService = iosService,
        _api = api ?? AesHardwareKeyHostApi();

  @override
  Future<void> generateKey(
    String identifier, {
    required CryptoVaultAesKeyOptions options,
  }) async {
    // The Android library cannot refuse a software key yet, so this level
    // stops here and no key is made.
    if (options.android.hardwareLevel ==
        CryptoVaultAndroidHardwareLevel.trustedEnvironment) {
      throw const CryptoVaultException(
        code: CryptoVaultErrorCode.algorithmNotSupported,
        message: 'The trustedEnvironment level is not available yet. '
            'Use strongBox.',
      );
    }
    return platformCall(
      () => _api.generateKey(
        identifier,
        _iosService,
        AesKeyOptionsMessage(
          android: AndroidAesKeyOptionsMessage(
            strongBoxBacked: true,
            unlockedDeviceRequired: options.android.unlockedDeviceRequired,
            userAuthenticationValiditySeconds:
                options.android.userAuthenticationValiditySeconds,
          ),
        ),
      ),
    );
  }

  @override
  Future<Uint8List> encrypt({
    required String identifier,
    required Uint8List plainText,
    required Uint8List aad,
  }) =>
      platformCall(() => _api.encrypt(identifier, _iosService, plainText, aad));

  @override
  Future<Uint8List> decrypt({
    required String identifier,
    required Uint8List payload,
    required Uint8List aad,
  }) =>
      platformCall(() => _api.decrypt(identifier, _iosService, payload, aad));
}
