import 'dart:typed_data';

import 'package:crypto_vault/src/aes/crypto_vault_aes_key_options.dart';
import 'package:crypto_vault/src/aes/crypto_vault_aes_key_store_default.dart';

/// AES-256-GCM with a key kept by the platform.
///
/// The payload is the same as in `CryptoVaultAes`:
/// `| version (1) | nonce (12) | cipher text | tag (16) |`.
///
/// Android keeps the key in Android Keystore, so it never leaves the key store.
/// iOS wraps the AES key with a Secure Enclave P-256 key and keeps only the
/// wrapped bytes in the Keychain; the AES key is plain data in memory only
/// during one call. The Simulator has no Secure Enclave and fails with
/// `algorithmNotSupported`. Every failure is thrown as a
/// `CryptoVaultException`.
///
/// Keys do not survive an app reinstall or a device restore, and a key can be
/// invalidated. Never keep data encrypted by this class as the only copy.
abstract class CryptoVaultAesKeyStore {
  factory CryptoVaultAesKeyStore() = CryptoVaultAesKeyStoreDefault;

  /// Creates a key under [alias].
  ///
  /// Throws `keyAlreadyExists` when the alias is taken. Call [deleteKey] first
  /// to replace a key; data it protected can then never be opened.
  Future<void> generateKey(
    String alias, {
    CryptoVaultAesKeyOptions options = const CryptoVaultAesKeyOptions(),
  });

  /// Encrypts [plainText] (at most 16 MiB) and returns the payload.
  ///
  /// [aad] is required and not empty; [decrypt] needs the same bytes.
  Future<Uint8List> encrypt({
    required String alias,
    required Uint8List plainText,
    required Uint8List aad,
  });

  /// Opens a payload from [encrypt]. Throws `integrityCheckFailed`, always with
  /// the same message, when the payload or [aad] do not match. Problems with
  /// the key itself keep their own code, such as `keyNotFound`.
  Future<Uint8List> decrypt({
    required String alias,
    required Uint8List payload,
    required Uint8List aad,
  });

  Future<bool> isKeyExist(String alias);

  Future<void> deleteKey(String alias);
}
