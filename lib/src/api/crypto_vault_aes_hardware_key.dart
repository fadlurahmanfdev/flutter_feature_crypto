import 'dart:typed_data';

import 'package:crypto_vault/src/config/crypto_vault_aes_key_options.dart';
import 'package:crypto_vault/src/internal/crypto_vault_aes_hardware_key_default.dart';

/// AES-256-GCM with a key kept in secure hardware. This is the class to use
/// when the key must not be exportable. Use `CryptoVaultAes` only when it must
/// be. There is no software fallback and no option to allow one: where the
/// hardware is missing, the call fails.
///
/// The payload is the same as in `CryptoVaultAes`:
/// `| nonce (12) | cipher text | tag (16) |`. Every failure is thrown as a
/// `CryptoVaultException`.
///
/// What this class does (flow):
/// - Android keeps the key in Android Keystore, so it never leaves the key
///   store.
/// - iOS always requires the Secure Enclave. It makes a P-256 wrapping key
///   there, wraps a new AES key with it and saves only the wrapped bytes in the
///   Keychain. Each call unwraps the AES key inside the enclave, uses it and
///   drops it, so the key is plain bytes in native memory during one call. A
///   device or Simulator without a Secure Enclave fails with
///   `algorithmNotSupported`.
/// - Never replaces a key. Generating under a taken alias fails.
/// - Authenticates the `aad` you pass, as it is, and adds no version, key ID or
///   label.
///
/// What your app decides (contract):
/// - What `aad` holds, how the payload is packed and how big data is split.
///   Read `CryptoVaultAes`.
/// - How many messages one key may protect, and when to rotate it.
/// - Which alias is used for which purpose. Use one alias for one purpose only.
///   On iOS the alias names both the wrapping key and the Keychain item.
/// - The iOS settings (user authentication and accessibility). Swift has no
///   defaults for them.
///
/// Keys do not survive an app reinstall or a device restore, and a key can be
/// invalidated. Never keep data encrypted by this class as the only copy.
abstract class CryptoVaultAesHardwareKey {
  factory CryptoVaultAesHardwareKey() = CryptoVaultAesHardwareKeyDefault;

  /// Creates a key under [alias].
  ///
  /// Throws `keyAlreadyExists` when the alias is taken. Call [deleteKey] first
  /// to replace a key; data it protected can then never be opened.
  Future<void> generateKey(
    String alias, {
    required CryptoVaultAesKeyOptions options,
  });

  /// Encrypts [plainText] and returns the payload.
  ///
  /// Android refuses a plain text over 16 MiB (`invalidArgument`). iOS has no
  /// limit. [aad] may be empty; [decrypt] needs the same bytes.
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
