import 'dart:typed_data';

import 'package:crypto_vault/src/api/unknown/crypto_vault_p256_hardware_key.dart';
import 'package:crypto_vault/src/config/crypto_vault_android_hardware_level.dart';
import 'package:crypto_vault/src/config/crypto_vault_p256_key_options.dart';
import 'package:crypto_vault/src/core/crypto_vault_error_code.dart';
import 'package:crypto_vault/src/core/crypto_vault_exception.dart';
import 'package:crypto_vault/src/platform/crypto_vault_platform_call.dart';
import 'package:crypto_vault/src/platform/messages.g.dart';

class CryptoVaultP256HardwareKeyDefault implements CryptoVaultP256HardwareKey {
  final P256HardwareKeyHostApi _api;

  CryptoVaultP256HardwareKeyDefault({P256HardwareKeyHostApi? api})
      : _api = api ?? P256HardwareKeyHostApi();

  @override
  Future<Uint8List> generateKey(
    String alias, {
    required CryptoVaultP256KeyOptions options,
  }) async {
    final android = options.android;
    // The Android library cannot make a key that is refused in software yet
    // (D12), so this level stops here and no key is made.
    if (android.hardwareLevel ==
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
        P256KeyOptionsMessage(
          android: AndroidP256KeyOptionsMessage(
            strongBoxBacked: true,
            unlockedDeviceRequired: android.unlockedDeviceRequired,
            userAuthenticationValiditySeconds:
                android.userAuthenticationValiditySeconds,
          ),
        ),
      ),
    );
  }

  @override
  Future<Uint8List> getPublicKey(String alias) =>
      platformCall(() => _api.getPublicKey(alias));

  @override
  Future<Uint8List> deriveAesKey({
    required String alias,
    required Uint8List peerPublicKey,
    required Uint8List info,
    required Uint8List salt,
  }) =>
      platformCall(() => _api.deriveAesKey(alias, peerPublicKey, info, salt));

  @override
  Future<bool> isKeyExist(String alias) =>
      platformCall(() => _api.isKeyExist(alias));

  @override
  Future<void> deleteKey(String alias) =>
      platformCall(() => _api.deleteKey(alias));
}
