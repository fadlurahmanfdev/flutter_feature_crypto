import 'package:crypto_vault/src/key_manager/crypto_vault_key_manager.dart';
import 'package:crypto_vault/src/platform/crypto_vault_platform_call.dart';
import 'package:crypto_vault/src/platform/messages.g.dart';

class CryptoVaultKeyManagerDefault implements CryptoVaultKeyManager {
  final KeyManagerHostApi _api;

  CryptoVaultKeyManagerDefault({KeyManagerHostApi? api})
      : _api = api ?? KeyManagerHostApi();

  @override
  Future<bool> isStrongBoxSupported() =>
      platformCall(_api.isStrongBoxSupported);
}
