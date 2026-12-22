import 'dart:typed_data';

import 'package:crypto_vault/src/config/crypto_vault_x25519_android_key_options.dart';
import 'package:crypto_vault/src/internal/crypto_vault_x25519_android_key_store_default.dart';

/// X25519 agreement with a private key that never leaves Android Keystore.
/// Public keys are 32 raw bytes, the same as `CryptoVaultX25519`, and the derived
/// key is the same too.
///
/// Android only. The class is named for the platform because iOS has no key of
/// this type that stays between launches: the Swift library has X25519 for a
/// one-time key in memory only. On iOS every method fails with
/// `algorithmNotSupported`, and `CryptoVaultX25519` still works there, because it
/// runs in Dart.
///
/// What this class does (flow):
/// - Needs Android 13 (API 33). Older versions fail with `algorithmNotSupported`.
/// - Android cannot promise secure hardware for this key. StrongBox does not hold
///   X25519, and many devices keep the key in software.
/// - Never replaces a key: generating under a taken alias fails.
/// - Agrees with the peer, derives a 32-byte key with HKDF-SHA256 and returns
///   only that key. The raw shared secret is never returned, and the derived key
///   is plain bytes in your app.
///
/// What your app decides (contract):
/// - What `info` and `salt` hold, who the peer is, and how long a derived key
///   lives. Read `CryptoVaultX25519`.
/// - Which alias is used for which purpose, how to register the public key, and
///   how to rotate (a new alias).
/// - What happens when the key is gone. Keys do not survive an app reinstall or a
///   device restore, and a key can be invalidated.
abstract class CryptoVaultX25519AndroidKeyStore {
  factory CryptoVaultX25519AndroidKeyStore() =
      CryptoVaultX25519AndroidKeyStoreDefault;

  /// Creates a key under [alias] and returns its 32-byte public key.
  ///
  /// Throws `keyAlreadyExists` when the alias is taken. Call [deleteKey] first to
  /// replace a key.
  Future<Uint8List> generateKey(
    String alias, {
    CryptoVaultX25519AndroidKeyOptions options =
        const CryptoVaultX25519AndroidKeyOptions(),
  });

  /// Returns the 32-byte public key under [alias]. Throws `keyNotFound` when
  /// nothing is stored there.
  Future<Uint8List> getPublicKey(String alias);

  /// Agrees with [peerPublicKey] using the key under [alias], derives a 32-byte
  /// AES key and returns it. The parameters are the same as in
  /// `CryptoVaultX25519.deriveAesKey`.
  Future<Uint8List> deriveAesKey({
    required String alias,
    required Uint8List peerPublicKey,
    required Uint8List info,
    required Uint8List salt,
  });

  Future<bool> isKeyExist(String alias);

  Future<void> deleteKey(String alias);
}
