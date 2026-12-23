import 'dart:typed_data';

import 'package:crypto_vault/src/config/crypto_vault_x25519_key_options.dart';
import 'package:crypto_vault/src/internal/crypto_vault_x25519_hardware_key_default.dart';

/// X25519 agreement with a private key protected by the platform. Public keys
/// are 32 raw bytes, the same as `CryptoVaultX25519`, and the derived key is the
/// same too.
///
/// Flow (this class):
/// - Android keeps the key in Android Keystore (Android 13+). StrongBox does not
///   hold X25519, so Android cannot promise secure hardware for this key.
/// - iOS makes the key in software, encrypts it with a P-256 key in the Secure
///   Enclave and keeps the result in the Keychain. The private key is in app
///   memory during each agreement.
/// - Never replaces a key: generating under a taken identifier fails.
/// - Returns only the key derived with HKDF-SHA256, never the shared secret.
///
/// Contract (your app): the identifier, what `info` and `salt` hold, who the
/// peer is and how long a key lives. Read `CryptoVaultX25519`.
///
/// Every failure is thrown as a `CryptoVaultException`.
abstract class CryptoVaultX25519HardwareKey {
  /// [iosService] is the Keychain service that iOS saves the key under. Leave
  /// it out to use the default of the Swift library. Pass the same value on
  /// every use of a key. Android ignores it. It does not separate identifiers,
  /// so an identifier must be unique across services.
  factory CryptoVaultX25519HardwareKey({String? iosService}) =
      CryptoVaultX25519HardwareKeyDefault;

  /// Makes a key under [identifier] and returns its 32-byte public key. Throws
  /// `keyAlreadyExists` when the identifier is taken.
  Future<Uint8List> generateKey(
    String identifier, {
    CryptoVaultX25519KeyOptions options = const CryptoVaultX25519KeyOptions(),
  });

  /// Android only. iOS throws [UnimplementedError], so keep the public key that
  /// [generateKey] returns.
  Future<Uint8List> getPublicKey(String identifier);

  /// The parameters are the same as in `CryptoVaultX25519.deriveAesKey`.
  Future<Uint8List> deriveAesKey({
    required String identifier,
    required Uint8List peerPublicKey,
    required Uint8List info,
    required Uint8List salt,
  });

  Future<bool> isKeyExist(String identifier);
}
