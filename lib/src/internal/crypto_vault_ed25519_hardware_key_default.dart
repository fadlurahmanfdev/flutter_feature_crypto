import 'dart:typed_data';

import 'package:crypto_vault/src/api/signing/crypto_vault_ed25519_hardware_key.dart';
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
    String identifier, {
    CryptoVaultEd25519KeyOptions options = const CryptoVaultEd25519KeyOptions(),
  }) {
    return platformCall(
      () => _api.generateKey(
        identifier,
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
  Future<Uint8List> sign({
    required String identifier,
    required Uint8List data,
  }) =>
      platformCall(() => _api.sign(identifier, data));
}
