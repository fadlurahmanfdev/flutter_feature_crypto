import 'dart:typed_data';

import 'package:crypto_vault/src/config/crypto_vault_rsa_key_options.dart';
import 'package:crypto_vault/src/internal/crypto_vault_rsa_oaep_hardware_key_default.dart';

/// RSA-OAEP (SHA-256, MGF1 with SHA-256) with a key protected by the platform.
///
/// Android keeps the private key in Android Keystore. It asks for 3072 bits and
/// falls back to 2048. iOS makes a 3072-bit key, encrypts it with a P-256 key
/// in the Secure Enclave and keeps the result in the Keychain, so the private
/// key is in app memory during each private key call.
///
/// Public keys are X.509 DER. Every failure is thrown as a
/// `CryptoVaultException`. Use one identifier for one class.
///
/// Flow (this class): key generation, storage and padding.
/// Android needs API 35 and throws `algorithmNotSupported` below it.
/// Contract (your app): the identifier and what the plain text means.
abstract class CryptoVaultRsaOaepHardwareKey {
  /// [iosService] is the Keychain service that iOS saves the key under. Leave
  /// it out to use the default of the Swift library. Pass the same value on
  /// every use of a key. Android ignores it. It does not separate identifiers,
  /// so an identifier must be unique across services.
  factory CryptoVaultRsaOaepHardwareKey({String? iosService}) =
      CryptoVaultRsaOaepHardwareKeyDefault;

  /// Makes a key pair under [identifier] and returns its public key. Throws
  /// `keyAlreadyExists` when the identifier is taken.
  Future<Uint8List> generateKey(
    String identifier, {
    CryptoVaultRsaKeyOptions options = const CryptoVaultRsaKeyOptions(),
  });

  Future<Uint8List> getPublicKey(String identifier);

  /// Encrypts for the key under [identifier]. Uses the public key only.
  Future<Uint8List> encrypt({
    required String identifier,
    required Uint8List plainText,
  });

  Future<Uint8List> decrypt({
    required String identifier,
    required Uint8List encrypted,
  });
}
