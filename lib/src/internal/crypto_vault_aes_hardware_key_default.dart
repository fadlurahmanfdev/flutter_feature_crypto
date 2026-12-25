import 'dart:typed_data';

import 'package:crypto_vault/src/api/encryption/crypto_vault_aes_hardware_key.dart';
import 'package:crypto_vault/src/config/crypto_vault_aes_key_options.dart';
import 'package:crypto_vault/src/config/crypto_vault_android_hardware_level.dart';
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
    return platformCall(
      () => _api.generateKey(
        identifier,
        _iosService,
        AesKeyOptionsMessage(
          android: AndroidAesKeyOptionsMessage(
            strongBoxBacked: options.android.hardwareLevel ==
                CryptoVaultAndroidHardwareLevel.strongBox,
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
