import 'dart:typed_data';

import 'package:crypto_vault/src/api/signing/crypto_vault_ed25519_hardware_key.dart';
import 'package:crypto_vault/src/config/crypto_vault_ed25519_key_options.dart';
import 'package:crypto_vault/src/internal/crypto_vault_ed25519_default.dart';
import 'package:crypto_vault/src/platform/crypto_vault_platform_call.dart';
import 'package:crypto_vault/src/platform/messages.g.dart';

class CryptoVaultEd25519HardwareKeyDefault
    implements CryptoVaultEd25519HardwareKey {
  final Ed25519HardwareKeyHostApi _api;
  final String? _iosService;
  final CryptoVaultEd25519Default _ed25519;

  CryptoVaultEd25519HardwareKeyDefault(
      {Ed25519HardwareKeyHostApi? api,
      CryptoVaultEd25519Default? ed25519,
      String? iosService})
      : _iosService = iosService,
        _api = api ?? Ed25519HardwareKeyHostApi(),
        _ed25519 = ed25519 ?? CryptoVaultEd25519Default();

  @override
  Future<Uint8List> generateKey(
    String identifier, {
    CryptoVaultEd25519KeyOptions options = const CryptoVaultEd25519KeyOptions(),
  }) {
    return platformCall(
      () => _api.generateKey(
        identifier,
        _iosService,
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
      platformCall(() => _api.sign(identifier, _iosService, data));

  @override
  Future<bool> verify({
    required Uint8List publicKey,
    required Uint8List data,
    required Uint8List signature,
  }) =>
      _ed25519.verify(publicKey: publicKey, data: data, signature: signature);
}
