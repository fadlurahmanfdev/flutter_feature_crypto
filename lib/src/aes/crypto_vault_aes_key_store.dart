import 'dart:typed_data';

import 'package:crypto_vault/src/aes/crypto_vault_aes_key_store_default.dart';
import 'package:crypto_vault/src/aes/crypto_vault_aes_key_options.dart';
import 'package:crypto_vault/src/aes/crypto_vault_encrypted_data.dart';
import 'package:crypto_vault/src/aes/crypto_vault_aes_mode.dart';

/// AES with keys that never leave the platform key store.
///
/// Android uses Android Keystore. iOS is not implemented yet and every method
/// throws [UnimplementedError]. Other failures are thrown as a
/// `CryptoVaultException`.
abstract class CryptoVaultAesKeyStore {
  factory CryptoVaultAesKeyStore() = CryptoVaultAesKeyStoreDefault;

  /// Creates a key under [alias], replacing any key already there.
  Future<void> generateKey(
    String alias, {
    CryptoVaultAesKeyOptions options = const CryptoVaultAesKeyOptions(),
  });

  /// [mode] must be the mode the key was generated with.
  Future<CryptoVaultEncryptedData> encrypt({
    required String alias,
    required Uint8List plainText,
    CryptoVaultAesMode mode = CryptoVaultAesMode.gcm,
  });

  /// Decrypts [encrypted]. [iv] and [mode] must match the encryption.
  Future<Uint8List> decrypt({
    required String alias,
    required Uint8List encrypted,
    required Uint8List iv,
    CryptoVaultAesMode mode = CryptoVaultAesMode.gcm,
  });

  Future<bool> isKeyExist(String alias);

  Future<void> deleteKey(String alias);
}
