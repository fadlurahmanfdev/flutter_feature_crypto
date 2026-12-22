import 'dart:typed_data';

import 'package:crypto_vault/src/api/unknown/crypto_vault_ed25519_hardware_key.dart';
import 'package:crypto_vault/src/config/crypto_vault_ed25519_key_options.dart';
import 'package:crypto_vault/src/platform/crypto_vault_platform_call.dart';
import 'package:crypto_vault/src/platform/messages.g.dart';

class CryptoVaultEd25519HardwareKeyDefault
    implements CryptoVaultEd25519HardwareKey {
  final Ed25519HardwareKeyHostApi _api;

  CryptoVaultEd25519HardwareKeyDefault({Ed25519HardwareKeyHostApi? api})
      : _api = api ?? Ed25519HardwareKeyHostApi();

  @override
  Future<Uint8List> generateKey(
    String alias, {
    CryptoVaultEd25519KeyOptions options = const CryptoVaultEd25519KeyOptions(),
  }) {
    return platformCall(
      () => _api.generateKey(
        alias,
        Ed25519KeyOptionsMessage(
          android: AndroidEd25519KeyOptionsMessage(
            unlockedDeviceRequired: options.android.unlockedDeviceRequired,
            userAuthenticationValiditySeconds:
                options.android.userAuthenticationValiditySeconds,
          ),
        ),
      ),
    );
  }

  @override
  Future<Uint8List> getPublicKey(String alias) =>
      platformCall(() => _api.getPublicKey(alias));

  @override
  Future<Uint8List> sign({required String alias, required Uint8List data}) =>
      platformCall(() => _api.sign(alias, data));

  @override
  Future<bool> isKeyExist(String alias) =>
      platformCall(() => _api.isKeyExist(alias));

  @override
  Future<void> deleteKey(String alias) =>
      platformCall(() => _api.deleteKey(alias));
}
