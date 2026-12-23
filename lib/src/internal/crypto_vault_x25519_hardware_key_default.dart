import 'dart:typed_data';

import 'package:crypto_vault/src/api/key_agreement/crypto_vault_x25519_hardware_key.dart';
import 'package:crypto_vault/src/config/crypto_vault_x25519_key_options.dart';
import 'package:crypto_vault/src/platform/crypto_vault_platform_call.dart';
import 'package:crypto_vault/src/platform/messages.g.dart';

class CryptoVaultX25519HardwareKeyDefault
    implements CryptoVaultX25519HardwareKey {
  final X25519HardwareKeyHostApi _api;
  final String? _iosService;

  CryptoVaultX25519HardwareKeyDefault(
      {X25519HardwareKeyHostApi? api, String? iosService})
      : _iosService = iosService,
        _api = api ?? X25519HardwareKeyHostApi();

  @override
  Future<Uint8List> generateKey(
    String identifier, {
    CryptoVaultX25519KeyOptions options = const CryptoVaultX25519KeyOptions(),
  }) {
    return platformCall(
      () => _api.generateKey(
        identifier,
        _iosService,
        X25519KeyOptionsMessage(
          android: AndroidX25519KeyOptionsMessage(
            unlockedDeviceRequired: options.android.unlockedDeviceRequired,
            userAuthenticationValiditySeconds:
                options.android.userAuthenticationValiditySeconds,
          ),
        ),
      ),
    );
  }

  @override
  Future<Uint8List> getPublicKey(String identifier) =>
      platformCall(() => _api.getPublicKey(identifier, _iosService));

  @override
  Future<Uint8List> deriveAesKey({
    required String identifier,
    required Uint8List peerPublicKey,
    required Uint8List info,
    required Uint8List salt,
  }) =>
      platformCall(() => _api.deriveAesKey(
          identifier, _iosService, peerPublicKey, info, salt));

  @override
  Future<bool> isKeyExist(String identifier) =>
      platformCall(() => _api.isKeyExist(identifier, _iosService));
}
