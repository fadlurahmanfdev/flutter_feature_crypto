import 'dart:typed_data';

import 'package:crypto_vault/src/api/crypto_vault_aes_hardware_key.dart';
import 'package:crypto_vault/src/config/crypto_vault_aes_key_options.dart';
import 'package:crypto_vault/src/config/crypto_vault_android_hardware_level.dart';
import 'package:crypto_vault/src/core/crypto_vault_error_code.dart';
import 'package:crypto_vault/src/core/crypto_vault_exception.dart';
import 'package:crypto_vault/src/platform/crypto_vault_platform_call.dart';
import 'package:crypto_vault/src/platform/messages.g.dart';

class CryptoVaultAesHardwareKeyDefault implements CryptoVaultAesHardwareKey {
  final AesHardwareKeyHostApi _api;

  CryptoVaultAesHardwareKeyDefault({AesHardwareKeyHostApi? api})
      : _api = api ?? AesHardwareKeyHostApi();

  @override
  Future<void> generateKey(
    String alias, {
    required CryptoVaultAesKeyOptions options,
  }) async {
    final ios = options.ios;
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
        alias,
        AesKeyOptionsMessage(
          android: AndroidAesKeyOptionsMessage(
            strongBoxBacked: true,
            unlockedDeviceRequired: options.android.unlockedDeviceRequired,
            userAuthenticationValiditySeconds:
                options.android.userAuthenticationValiditySeconds,
          ),
          ios: IosAesKeyOptionsMessage(
            userAuthentication: IosUserAuthenticationMessage
                .values[ios.userAuthentication.index],
            dataAccessibility:
                IosDataAccessibilityMessage.values[ios.dataAccessibility.index],
          ),
        ),
      ),
    );
  }

  @override
  Future<Uint8List> encrypt({
    required String alias,
    required Uint8List plainText,
    required Uint8List aad,
  }) =>
      platformCall(() => _api.encrypt(alias, plainText, aad));

  @override
  Future<Uint8List> decrypt({
    required String alias,
    required Uint8List payload,
    required Uint8List aad,
  }) =>
      platformCall(() => _api.decrypt(alias, payload, aad));

  @override
  Future<bool> isKeyExist(String alias) =>
      platformCall(() => _api.isKeyExist(alias));

  @override
  Future<void> deleteKey(String alias) =>
      platformCall(() => _api.deleteKey(alias));
}
