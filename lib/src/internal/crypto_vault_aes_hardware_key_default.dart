import 'dart:typed_data';

import 'package:crypto_vault/src/config/crypto_vault_aes_key_options.dart';
import 'package:crypto_vault/src/api/crypto_vault_aes_hardware_key.dart';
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
  }) {
    final ios = options.ios;
    return platformCall(
      () => _api.generateKey(
        alias,
        AesKeyOptionsMessage(
          android: AndroidAesKeyOptionsMessage(
            strongBoxBacked: options.android.strongBoxBacked,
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
