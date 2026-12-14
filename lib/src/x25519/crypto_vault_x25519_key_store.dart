import 'dart:typed_data';

import 'package:crypto_vault/src/x25519/crypto_vault_x25519_key_store_default.dart';

/// X25519 with private keys that never leave the platform key store.
/// Public keys are 32 raw bytes, the same format as `CryptoVaultX25519`.
///
/// Needs Android 13 (API 33) or newer; older versions fail with
/// `algorithmNotSupported`. iOS is not implemented yet and every method throws
/// [UnimplementedError]. Other failures are thrown as a `CryptoVaultException`.
abstract class CryptoVaultX25519KeyStore {
  factory CryptoVaultX25519KeyStore() = CryptoVaultX25519KeyStoreDefault;

  /// Creates a key pair under [alias], replacing any key already there, and
  /// returns its public key.
  ///
  /// A positive [userAuthenticationValiditySeconds] lets the private key be used
  /// for that long after the user unlocks with biometrics or the device
  /// credential. No prompt is shown by this library.
  Future<Uint8List> generateKey(
    String alias, {
    int? userAuthenticationValiditySeconds,
  });

  Future<Uint8List> getPublicKey(String alias);

  /// Agrees with [peerPublicKey] and returns a 32-byte AES key (HKDF-SHA256).
  /// [info] must not be empty, and both sides pass the same [info] and [salt].
  /// The raw shared secret cannot be read.
  Future<Uint8List> deriveAesKey({
    required String alias,
    required Uint8List peerPublicKey,
    required Uint8List info,
    Uint8List? salt,
  });

  Future<bool> isKeyExist(String alias);

  Future<void> deleteKey(String alias);
}
