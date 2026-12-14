import 'dart:typed_data';

import 'package:crypto_vault/src/ec/crypto_vault_ec_key_options.dart';
import 'package:crypto_vault/src/ec/crypto_vault_ec_key_store_default.dart';

/// EC P-256 with private keys that never leave the platform key store. Keys and
/// signatures have the same format as in `CryptoVaultEc`.
///
/// iOS is not implemented yet and every method throws [UnimplementedError].
/// Other failures are thrown as a `CryptoVaultException`.
abstract class CryptoVaultEcKeyStore {
  factory CryptoVaultEcKeyStore() = CryptoVaultEcKeyStoreDefault;

  /// Creates a key pair under [alias], replacing any key already there, and
  /// returns its public key.
  Future<Uint8List> generateKey(
    String alias, {
    CryptoVaultEcKeyOptions options = const CryptoVaultEcKeyOptions(),
  });

  Future<Uint8List> getPublicKey(String alias);

  Future<Uint8List> sign({required String alias, required Uint8List data});

  /// Returns `false` for a signature that does not match.
  Future<bool> verify({
    required String alias,
    required Uint8List data,
    required Uint8List signature,
  });

  /// Agrees with [peerPublicKey] and returns a 32-byte AES key (HKDF-SHA256).
  /// [info] must not be empty, and both sides pass the same [info] and [salt].
  ///
  /// Needs Android 12 (API 31) or newer, for keys generated on such a version.
  Future<Uint8List> deriveAesKey({
    required String alias,
    required Uint8List peerPublicKey,
    required Uint8List info,
    Uint8List? salt,
  });

  Future<bool> isKeyExist(String alias);

  Future<void> deleteKey(String alias);
}
