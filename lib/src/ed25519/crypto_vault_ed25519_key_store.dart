import 'dart:typed_data';

import 'package:crypto_vault/src/ed25519/crypto_vault_ed25519_key_store_default.dart';

/// Ed25519 with private keys that never leave the platform key store.
/// Public keys are 32 raw bytes, the same format as `CryptoVaultEd25519`.
///
/// Needs Android 13 (API 33) or newer; older versions fail with
/// `algorithmNotSupported`. iOS is not implemented yet and every method throws
/// [UnimplementedError]. Other failures are thrown as a `CryptoVaultException`.
abstract class CryptoVaultEd25519KeyStore {
  factory CryptoVaultEd25519KeyStore() = CryptoVaultEd25519KeyStoreDefault;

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

  /// Signs at most 16 KiB.
  Future<Uint8List> sign({required String alias, required Uint8List data});

  /// Returns `false` for a signature that does not match.
  Future<bool> verify({
    required String alias,
    required Uint8List data,
    required Uint8List signature,
  });

  Future<bool> isKeyExist(String alias);

  Future<void> deleteKey(String alias);
}
