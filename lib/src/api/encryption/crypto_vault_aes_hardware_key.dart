import 'dart:typed_data';

import 'package:crypto_vault/src/config/crypto_vault_aes_key_options.dart';
import 'package:crypto_vault/src/internal/crypto_vault_aes_hardware_key_default.dart';

/// AES-256-GCM with a key kept in secure hardware. The key never leaves the
/// device. There is no software fallback and no option to allow one: where the
/// hardware is missing, the call fails. Every failure is thrown as a
/// `CryptoVaultException`.
///
/// Every function takes an `identifier`, which names the key. Its meaning
/// depends on the platform:
/// - Android: the Android Keystore alias of the AES key.
/// - iOS: the tag of the P-256 key in the Secure Enclave. The same value is the
///   Keychain account of the encrypted AES key.
///
/// What this class does (flow):
/// - Android makes the key in Android Keystore under the identifier, and
///   encrypts with it.
/// - iOS makes a P-256 key in the Secure Enclave, makes an AES key in software,
///   encrypts the AES key with the P-256 key and saves the encrypted bytes in
///   the Keychain. To encrypt, it loads those bytes, opens them with the
///   P-256 key and encrypts with the AES key. Decrypting does the same and
///   opens the payload with the AES key. A device or Simulator without a
///   Secure Enclave fails with `algorithmNotSupported`.
/// - Never replaces a key. Generating under a taken identifier fails with
///   `keyAlreadyExists`.
///
/// What your app decides (contract):
/// - Which identifier is used for which purpose. Use one identifier for one
///   purpose only.
///
/// Keys do not survive an app reinstall or a device restore. Never keep data
/// encrypted with such a key as the only copy.
abstract class CryptoVaultAesHardwareKey {
  /// [iosService] is the Keychain service that iOS saves the key under. Leave
  /// it out to use the default of the Swift library. Pass the same value on
  /// every use of a key. Android ignores it. It does not separate identifiers,
  /// so an identifier must be unique across services.
  factory CryptoVaultAesHardwareKey({String? iosService}) =
      CryptoVaultAesHardwareKeyDefault;

  /// Creates a key under [identifier]. Completes when the key is stored.
  Future<void> generateKey(
    String identifier, {
    required CryptoVaultAesKeyOptions options,
  });

  /// Encrypts [plainText] with the key under [identifier] and returns
  /// `| nonce (12) | cipher text | tag (16) |`. [aad] is context that your app
  /// chooses. It is authenticated, not encrypted, and not stored in the
  /// payload, but [decrypt] needs the same bytes. It may be empty.
  ///
  /// Throws `keyNotFound` when no key has this identifier.
  Future<Uint8List> encrypt({
    required String identifier,
    required Uint8List plainText,
    required Uint8List aad,
  });

  /// Opens a payload from [encrypt] with the key under [identifier] and returns
  /// the plain text. [aad] must be the bytes given to [encrypt].
  ///
  /// Throws `keyNotFound` when no key has this identifier, and
  /// `integrityCheckFailed` when the payload or [aad] do not match.
  Future<Uint8List> decrypt({
    required String identifier,
    required Uint8List payload,
    required Uint8List aad,
  });
}
