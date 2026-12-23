import 'package:crypto_vault/src/internal/crypto_vault_key_manager_default.dart';
import 'package:crypto_vault/src/model/crypto_vault_key_protection_level.dart';

/// Key operations that do not depend on the key's algorithm.
abstract class CryptoVaultKeyManager {
  factory CryptoVaultKeyManager() = CryptoVaultKeyManagerDefault;

  /// Whether this device has secure hardware for keys.
  ///
  /// On Android it is `true` for StrongBox, a TEE, or secure hardware of a kind
  /// the device cannot name (the levels `strongBox`, `trustedEnvironment` and
  /// `secureHardware` of `CryptoVaultKeyProtectionLevel`). On iOS it is `true`
  /// when the device has a Secure Enclave.
  ///
  /// `true` does not mean StrongBox. The classes that take `hardwareLevel:
  /// strongBox` still throw `strongBoxNotSupported` on a device with a TEE only.
  Future<bool> isHardwareKeySupported();

  /// Deletes the key under [identifier], whichever hardware key class made it.
  /// Does nothing when there is none. This cannot be undone.
  ///
  /// Android removes the Keystore entry. iOS removes the Keychain item and the
  /// Secure Enclave key. Give [iosService] when the key was made with one.
  /// Android ignores it.
  Future<void> deleteKey(String identifier, {String? iosService});

  /// Where the key under [identifier] is kept. Android only; iOS throws
  /// `algorithmNotSupported`. Throws `keyNotFound` when there is no such key.
  Future<CryptoVaultKeyProtectionLevel> getKeyProtectionLevel(
    String identifier,
  );
}
