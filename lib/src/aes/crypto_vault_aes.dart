import 'dart:typed_data';

import 'package:crypto_vault/src/aes/crypto_vault_aes_default.dart';
import 'package:crypto_vault/src/aes/crypto_vault_encrypted_data.dart';
import 'package:crypto_vault/src/aes/crypto_vault_aes_mode.dart';

/// AES with keys held by your code. Works on every platform.
///
/// Prefer `CryptoVaultAesKeyStore` when the key can stay on the device.
/// Every failure is thrown as a `CryptoVaultException`.
abstract class CryptoVaultAes {
  factory CryptoVaultAes() = CryptoVaultAesDefault;

  /// Returns `keySize / 8` random bytes. [keySize] must be 128 or 256.
  Uint8List generateKey({int keySize = 256});

  /// Encrypts [plainText] with a new random IV.
  Future<CryptoVaultEncryptedData> encrypt({
    required Uint8List key,
    required Uint8List plainText,
    CryptoVaultAesMode mode = CryptoVaultAesMode.gcm,
  });

  /// Decrypts [encrypted]. [iv] and [mode] must match the encryption.
  Future<Uint8List> decrypt({
    required Uint8List key,
    required Uint8List encrypted,
    required Uint8List iv,
    CryptoVaultAesMode mode = CryptoVaultAesMode.gcm,
  });
}
