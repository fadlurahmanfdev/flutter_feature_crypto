import 'dart:typed_data';

import 'package:crypto_vault/src/api/unknown/crypto_vault_x25519_android_key_store.dart';
import 'package:crypto_vault/src/config/crypto_vault_x25519_android_key_options.dart';
import 'package:crypto_vault/src/platform/crypto_vault_platform_call.dart';
import 'package:crypto_vault/src/platform/messages.g.dart';

class CryptoVaultX25519AndroidKeyStoreDefault
    implements CryptoVaultX25519AndroidKeyStore {
  final X25519AndroidKeyStoreHostApi _api;

  CryptoVaultX25519AndroidKeyStoreDefault({X25519AndroidKeyStoreHostApi? api})
      : _api = api ?? X25519AndroidKeyStoreHostApi();

  @override
  Future<Uint8List> generateKey(
    String alias, {
    CryptoVaultX25519AndroidKeyOptions options =
        const CryptoVaultX25519AndroidKeyOptions(),
  }) {
    return platformCall(
      () => _api.generateKey(
        alias,
        AndroidX25519KeyOptionsMessage(
          unlockedDeviceRequired: options.unlockedDeviceRequired,
          userAuthenticationValiditySeconds:
              options.userAuthenticationValiditySeconds,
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
