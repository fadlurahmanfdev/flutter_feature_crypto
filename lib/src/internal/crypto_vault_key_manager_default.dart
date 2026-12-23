import 'package:crypto_vault/src/api/key_manager/crypto_vault_key_manager.dart';
import 'package:crypto_vault/src/model/crypto_vault_key_protection_level.dart';
import 'package:crypto_vault/src/platform/crypto_vault_platform_call.dart';
import 'package:crypto_vault/src/platform/messages.g.dart';

class CryptoVaultKeyManagerDefault implements CryptoVaultKeyManager {
  final KeyManagerHostApi _api;

  CryptoVaultKeyManagerDefault({KeyManagerHostApi? api})
      : _api = api ?? KeyManagerHostApi();

  @override
  Future<bool> isHardwareKeySupported() =>
      platformCall(_api.isHardwareKeySupported);

  @override
  Future<void> deleteKey(String identifier, {String? iosService}) =>
      platformCall(() => _api.deleteKey(identifier, iosService));

  @override
  Future<CryptoVaultKeyProtectionLevel> getKeyProtectionLevel(
    String identifier,
  ) async {
    final level =
        await platformCall(() => _api.getKeyProtectionLevel(identifier));
    return switch (level) {
      KeyProtectionLevelMessage.software =>
        CryptoVaultKeyProtectionLevel.software,
      KeyProtectionLevelMessage.secureHardware =>
        CryptoVaultKeyProtectionLevel.secureHardware,
      KeyProtectionLevelMessage.trustedEnvironment =>
        CryptoVaultKeyProtectionLevel.trustedEnvironment,
      KeyProtectionLevelMessage.strongBox =>
        CryptoVaultKeyProtectionLevel.strongBox,
      KeyProtectionLevelMessage.unknown =>
        CryptoVaultKeyProtectionLevel.unknown,
    };
  }
}
