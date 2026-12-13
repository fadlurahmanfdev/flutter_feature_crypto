import 'package:crypto_vault/src/key_manager/crypto_vault_key_manager_default.dart';

/// Key store operations that do not depend on the key's algorithm.
///
/// iOS is not implemented yet and throws [UnimplementedError].
abstract class CryptoVaultKeyManager {
  factory CryptoVaultKeyManager() = CryptoVaultKeyManagerDefault;

  /// Whether keys can be kept in StrongBox on this device.
  Future<bool> isStrongBoxSupported();
}
