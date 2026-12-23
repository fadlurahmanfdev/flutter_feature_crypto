import 'dart:typed_data';

import 'package:crypto_vault/src/config/crypto_vault_ecdh_key_options.dart';
import 'package:crypto_vault/src/internal/crypto_vault_ecdh_hardware_key_default.dart';

/// ECDH key agreement on NIST P-256, followed by HKDF-SHA256, with a private key
/// that never leaves the platform. Public keys are X.509 DER (91 bytes), the same
/// as `CryptoVaultEcdh`, and the derived key is the same too, so the peer can use
/// `CryptoVaultEcdh` with the public key from this class.
///
/// What this class does (flow):
/// - The platform keeps the key in secure hardware. On Android the app chooses
///   the level (`hardwareLevel` in the Android options) and needs Android 12
///   (API 31): older versions fail with `algorithmNotSupported`. On iOS the
///   Secure Enclave holds the key, and a device without one fails with
///   `algorithmNotSupported`. There is no software fallback and no option to
///   allow one.
/// - Makes a key for agreement only. Never replaces a key: generating under a
///   taken alias fails.
/// - Agrees with the peer, derives a 32-byte key with HKDF-SHA256 and returns
///   only that key. The raw shared secret is never returned. The derived key is
///   plain bytes in your app, and Dart cannot erase it.
/// - Uses the `salt` and `info` you pass as they are. An empty salt means 32 zero
///   bytes.
/// - Takes the peer public key in the X.509 form.
/// - [deleteKey] works on Android only. On iOS it throws [UnimplementedError].
///
/// What your app decides (contract):
/// - What `info` and `salt` hold, who the peer is, how long a derived key lives
///   and how many messages it may seal. Read `CryptoVaultEcdh`.
/// - The peer should use a one-time key. A key that stays on both sides gives the
///   same keys every time and no forward secrecy.
/// - Which alias is used for which purpose, how to register the public key, and
///   how to rotate (a new alias).
/// - What happens when the key is gone. Keys do not survive an app reinstall or a
///   device restore, and a key can be invalidated. `deriveAesKey` then fails with
///   `keyPermanentlyInvalidated`. Plan how to register a new public key.
abstract class CryptoVaultEcdhHardwareKey {
  factory CryptoVaultEcdhHardwareKey() = CryptoVaultEcdhHardwareKeyDefault;

  /// Creates a key under [alias] and returns its X.509 public key.
  ///
  /// Throws `keyAlreadyExists` when the alias is taken. Call [deleteKey] first to
  /// replace a key; keys derived from it can then never be derived again.
  Future<Uint8List> generateKey(
    String alias, {
    required CryptoVaultEcdhKeyOptions options,
  });

  /// Returns the X.509 public key under [alias]. Throws `keyNotFound` when
  /// nothing is stored there.
  Future<Uint8List> getPublicKey(String alias);

  /// Agrees with [peerPublicKey] using the key under [alias], derives a 32-byte
  /// AES key and returns it. The parameters are the same as in
  /// `CryptoVaultEcdh.deriveAesKey`.
  Future<Uint8List> deriveAesKey({
    required String alias,
    required Uint8List peerPublicKey,
    required Uint8List info,
    required Uint8List salt,
  });

  Future<bool> isKeyExist(String alias);

  Future<void> deleteKey(String alias);
}
