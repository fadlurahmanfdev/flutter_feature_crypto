import 'dart:typed_data';

import 'package:crypto_vault/src/api/key_agreement/crypto_vault_ecdh_hardware_key.dart';
import 'package:crypto_vault/src/config/crypto_vault_android_hardware_level.dart';
import 'package:crypto_vault/src/config/crypto_vault_ecdh_key_options.dart';
import 'package:crypto_vault/src/core/crypto_vault_error_code.dart';
import 'package:crypto_vault/src/core/crypto_vault_exception.dart';
import 'package:crypto_vault/src/platform/crypto_vault_platform_call.dart';
import 'package:crypto_vault/src/platform/messages.g.dart';

/// The fixed X.509 header of a P-256 public key, before its 65-byte point.
const _header = [
  0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, //
  0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, //
  0x42, 0x00,
];

class CryptoVaultEcdhHardwareKeyDefault implements CryptoVaultEcdhHardwareKey {
  final EcdhHardwareKeyHostApi _api;

  CryptoVaultEcdhHardwareKeyDefault({EcdhHardwareKeyHostApi? api})
      : _api = api ?? EcdhHardwareKeyHostApi();

  @override
  Future<Uint8List> generateKey(
    String alias, {
    required CryptoVaultEcdhKeyOptions options,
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
    final publicKey = await platformCall(
      () => _api.generateKey(
        alias,
        EcdhKeyOptionsMessage(
          android: AndroidEcdhKeyOptionsMessage(
            strongBoxBacked: true,
            unlockedDeviceRequired: android.unlockedDeviceRequired,
            userAuthenticationValiditySeconds:
                android.userAuthenticationValiditySeconds,
          ),
        ),
      ),
    );
    return _x509(publicKey);
  }

  @override
  Future<Uint8List> getPublicKey(String alias) async =>
      _x509(await platformCall(() => _api.getPublicKey(alias)));

  @override
  Future<Uint8List> deriveAesKey({
    required String alias,
    required Uint8List peerPublicKey,
    required Uint8List info,
    required Uint8List salt,
  }) {
    // Android reads the X.509 key and iOS the 65-byte point inside it.
    final point = peerPublicKey.length == _header.length + 65
        ? peerPublicKey.sublist(_header.length)
        : peerPublicKey;
    return platformCall(
      () => _api.deriveAesKey(alias, peerPublicKey, point, info, salt),
    );
  }

  /// iOS answers with the 65-byte point, Android with X.509.
  Uint8List _x509(Uint8List publicKey) => publicKey.length == 65
      ? Uint8List.fromList([..._header, ...publicKey])
      : publicKey;

  @override
  Future<bool> isKeyExist(String alias) =>
      platformCall(() => _api.isKeyExist(alias));

  @override
  Future<void> deleteKey(String alias) =>
      platformCall(() => _api.deleteKey(alias));
}
