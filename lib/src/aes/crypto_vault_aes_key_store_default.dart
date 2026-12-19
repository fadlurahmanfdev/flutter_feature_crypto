import 'dart:typed_data';

import 'package:crypto_vault/src/aes/crypto_vault_aes_key_options.dart';
import 'package:crypto_vault/src/aes/crypto_vault_aes_key_store.dart';
import 'package:crypto_vault/src/platform/crypto_vault_platform_call.dart';
import 'package:crypto_vault/src/platform/messages.g.dart';

class CryptoVaultAesKeyStoreDefault implements CryptoVaultAesKeyStore {
  final AesKeyStoreHostApi _api;

  CryptoVaultAesKeyStoreDefault({AesKeyStoreHostApi? api})
      : _api = api ?? AesKeyStoreHostApi();

  @override
  Future<void> generateKey(
    String alias, {
    CryptoVaultAesKeyOptions options = const CryptoVaultAesKeyOptions(),
  }) {
    return platformCall(
      () => _api.generateKey(
        alias,
        AesKeyOptionsMessage(
          userAuthenticationValiditySeconds:
              options.userAuthenticationValiditySeconds,
          android: AndroidAesKeyOptionsMessage(
            strongBoxBacked: options.android.strongBoxBacked,
            unlockedDeviceRequired: options.android.unlockedDeviceRequired,
          ),
          ios: IosAesKeyOptionsMessage(
            invalidateOnBiometryChange: options.ios.invalidateOnBiometryChange,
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
