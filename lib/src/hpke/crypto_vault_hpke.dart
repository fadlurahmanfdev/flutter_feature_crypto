import 'dart:typed_data';

import 'package:crypto_vault/src/common/crypto_vault_key_pair.dart';
import 'package:crypto_vault/src/hpke/crypto_vault_hpke_default.dart';
import 'package:crypto_vault/src/hpke/crypto_vault_hpke_suite.dart';

/// Hybrid Public Key Encryption (RFC 9180) in base mode: anyone with the public
/// key can encrypt, and only the holder of the private key can decrypt. A new
/// ephemeral key is made inside every [encrypt] call.
///
/// HPKE does not prove who sent a message. Sign it, for example with Ed25519, if
/// the recipient must know. Keys are bytes held by your code; key store keys
/// cannot be used. Every failure is thrown as a `CryptoVaultException`.
///
/// | Suite | Public key | Private key | Added to the plain text |
/// |---|---|---|---|
/// | `x25519` | 32 bytes | 32 bytes | 48 bytes |
/// | `xWing` | 1216 bytes | 32 bytes | 1136 bytes |
///
/// `x25519` is pure Dart. `xWing` runs on Android only and throws
/// [UnimplementedError] on iOS.
abstract class CryptoVaultHpke {
  factory CryptoVaultHpke() = CryptoVaultHpkeDefault;

  Future<bool> isSupported(CryptoVaultHpkeSuite suite);

  Future<CryptoVaultKeyPair> generateKey({
    CryptoVaultHpkeSuite suite = CryptoVaultHpkeSuite.x25519,
  });

  /// Returns the encapsulated key followed by the cipher text and tag.
  ///
  /// [info] is required: your app's label for what the message is for, such as
  /// `com.example.chat/v1/message`. It is not secret, but [decrypt] needs the
  /// same bytes.
  Future<Uint8List> encrypt({
    required Uint8List recipientPublicKey,
    required Uint8List plainText,
    required Uint8List info,
    CryptoVaultHpkeSuite suite = CryptoVaultHpkeSuite.x25519,
  });

  /// Opens a payload from [encrypt]. Fails with `integrityCheckFailed` when the
  /// payload was changed, or the key, suite or [info] differ.
  Future<Uint8List> decrypt({
    required CryptoVaultKeyPair recipientKeyPair,
    required Uint8List encrypted,
    required Uint8List info,
    CryptoVaultHpkeSuite suite = CryptoVaultHpkeSuite.x25519,
  });
}
