import 'dart:typed_data';

import 'package:crypto_vault/src/config/crypto_vault_ed25519_key_options.dart';
import 'package:crypto_vault/src/internal/crypto_vault_ed25519_hardware_key_default.dart';

/// Ed25519 with a private key that never leaves the platform. Public keys are 32
/// raw bytes and signatures are 64 bytes, the same as `CryptoVaultEd25519`. A
/// signature from this class verifies with `CryptoVaultEd25519.verify` and with
/// any other Ed25519 verifier. [verify] runs the same code as
/// `CryptoVaultEd25519.verify` and needs no key on the device.
///
/// Every function takes an `identifier`, which names the key:
/// - Android: the Android Keystore alias of the key.
/// - iOS: the tag of the P-256 key in the Secure Enclave. The same value is the
///   Keychain account of the encrypted private key.
///
/// What this class does (flow):
/// - Android keeps the key in Android Keystore. It needs Android 13 (API 33),
///   and older versions fail with `algorithmNotSupported`. Android cannot
///   promise secure hardware for this key: StrongBox does not hold Ed25519, and
///   many devices keep the key in software.
/// - iOS makes an Ed25519 key in software and a P-256 key in the Secure
///   Enclave, encrypts the Ed25519 private key with the P-256 key and saves the
///   encrypted bytes in the Keychain. `sign` loads those bytes, opens them with
///   the P-256 key and signs. The private key is plain bytes in native memory
///   during one `sign` call. A device without a Secure Enclave fails with
///   `algorithmNotSupported`.
/// - Never replaces a key. Generating under a taken identifier fails with
///   `keyAlreadyExists`.
/// - Signs exactly the bytes you pass.
///
/// What your app decides (contract):
/// - What the signed bytes hold, where the public key of the signer comes from,
///   and how to stop replay. Read `CryptoVaultEd25519`.
/// - Which identifier is used for which purpose, and how to rotate (a new
///   identifier).
/// - How to register the public key with the party that verifies it.
/// - What happens when the key is gone. Keys do not survive an app reinstall or
///   a device restore.
abstract class CryptoVaultEd25519HardwareKey {
  /// [iosService] is the Keychain service that iOS saves the key under. Leave
  /// it out to use the default of the Swift library. Pass the same value on
  /// every use of a key. Android ignores it. It does not separate identifiers,
  /// so an identifier must be unique across services.
  factory CryptoVaultEd25519HardwareKey({String? iosService}) =
      CryptoVaultEd25519HardwareKeyDefault;

  /// Creates a key under [identifier] and returns its 32-byte public key. The
  /// public key cannot be read again, so keep it.
  Future<Uint8List> generateKey(
    String identifier, {
    CryptoVaultEd25519KeyOptions options = const CryptoVaultEd25519KeyOptions(),
  });

  /// Signs [data] and returns 64 bytes. Throws `keyNotFound` when no key has
  /// this identifier.
  Future<Uint8List> sign({
    required String identifier,
    required Uint8List data,
  });

  /// Returns `true` only for a valid signature of [data] by [publicKey]. It is
  /// the same function as `CryptoVaultEd25519.verify`, so read it for the rules.
  Future<bool> verify({
    required Uint8List publicKey,
    required Uint8List data,
    required Uint8List signature,
  });
}
