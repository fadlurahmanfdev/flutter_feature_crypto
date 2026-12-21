import 'package:crypto_vault/src/config/crypto_vault_ios_data_accessibility.dart';
import 'package:crypto_vault/src/config/crypto_vault_ios_user_authentication.dart';

/// AES key settings that only iOS has. The Swift library has no default for
/// any of them, so every field is required.
///
/// There is no `requireHardware` field. `CryptoVaultAesHardwareKey` always
/// requires the Secure Enclave, and `CryptoVaultAes` never calls iOS.
class CryptoVaultAesIosKeyOptions {
  /// Whether using the key asks the user. Any level other than `none` needs a
  /// Secure Enclave, which the hardware key class always requires anyway.
  final CryptoVaultIosUserAuthentication userAuthentication;

  /// When the wrapped key can be read from the Keychain.
  final CryptoVaultIosDataAccessibility dataAccessibility;

  const CryptoVaultAesIosKeyOptions({
    required this.userAuthentication,
    required this.dataAccessibility,
  });
}
