import 'package:crypto_vault/src/internal/crypto_vault_key_manager_default.dart';
import 'package:crypto_vault/src/model/crypto_vault_key_protection_level.dart';

/// Key operations that do not depend on the key's algorithm.
abstract class CryptoVaultKeyManager {
  factory CryptoVaultKeyManager() = CryptoVaultKeyManagerDefault;

  /// Whether this device has secure hardware for keys: StrongBox or a TEE on
  /// Android, the Secure Enclave on iOS.
  ///
  /// `true` does not mean StrongBox. The classes that take `hardwareLevel:
  /// strongBox` still throw `strongBoxNotSupported` on a device with a TEE only.
  Future<bool> isHardwareKeySupported();

  /// Where the key under [identifier] is kept. Android only; iOS throws
  /// `algorithmNotSupported`. Throws `keyNotFound` when there is no such key.
  Future<CryptoVaultKeyProtectionLevel> getKeyProtectionLevel(
    String identifier,
  );
}
