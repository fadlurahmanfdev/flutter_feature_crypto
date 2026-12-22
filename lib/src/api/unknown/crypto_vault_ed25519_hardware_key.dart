import 'dart:typed_data';

import 'package:crypto_vault/src/config/crypto_vault_ed25519_key_options.dart';
import 'package:crypto_vault/src/internal/crypto_vault_ed25519_hardware_key_default.dart';

/// Ed25519 with a private key that never leaves the platform. Public keys are 32
/// raw bytes and signatures are 64 bytes, the same as `CryptoVaultEd25519`. A
/// signature from this class verifies with `CryptoVaultEd25519.verify` and with
/// any other Ed25519 verifier. To verify, pass the public key bytes to that
/// class: this class has no `verify`.
///
/// What this class does (flow):
/// - Android keeps the key in Android Keystore. It needs Android 13 (API 33),
///   and older versions fail with `algorithmNotSupported`. Android cannot
///   promise secure hardware for this key: StrongBox does not hold Ed25519, and
///   many devices keep the key in software.
/// - iOS always requires the Secure Enclave. The Enclave cannot hold an Ed25519
///   key, so it holds a P-256 key that wraps the seed, and the Keychain keeps
///   only the wrapped bytes. The seed is plain bytes in native memory during one
///   `sign` call. A device without a Secure Enclave fails with
///   `algorithmNotSupported`.
/// - Never replaces a key. Generating under a taken alias fails.
/// - Signs exactly the bytes you pass. Android signs at most 16 KiB in one call
///   (`invalidArgument` above that) and iOS at most 1 MiB. Sign a hash of bigger
///   data. A signature made on iOS may differ byte for byte from one made on
///   Android, and both verify.
///
/// What your app decides (contract):
/// - What the signed bytes hold, where the public key of the signer comes from,
///   and how to stop replay. Read `CryptoVaultEd25519`.
/// - Which alias is used for which purpose, and how to rotate (a new alias).
/// - How to register the public key with the party that verifies it.
/// - What happens when the key is gone. Keys do not survive an app reinstall or
///   a device restore, and a key can be invalidated. `sign` then fails with
///   `keyPermanentlyInvalidated`. Plan how to register a new public key.
abstract class CryptoVaultEd25519HardwareKey {
  factory CryptoVaultEd25519HardwareKey() =
      CryptoVaultEd25519HardwareKeyDefault;

  /// Creates a key under [alias] and returns its 32-byte public key.
  ///
  /// Throws `keyAlreadyExists` when the alias is taken. Call [deleteKey] first to
  /// replace a key; data it signed can then never be signed again.
  Future<Uint8List> generateKey(
    String alias, {
    CryptoVaultEd25519KeyOptions options = const CryptoVaultEd25519KeyOptions(),
  });

  /// Returns the 32-byte public key under [alias]. Throws `keyNotFound` when
  /// nothing is stored there.
  Future<Uint8List> getPublicKey(String alias);

  /// Signs [data] and returns 64 bytes. Throws `invalidArgument` when [data] is
  /// over the limit of the platform.
  Future<Uint8List> sign({required String alias, required Uint8List data});

  Future<bool> isKeyExist(String alias);

  Future<void> deleteKey(String alias);
}
