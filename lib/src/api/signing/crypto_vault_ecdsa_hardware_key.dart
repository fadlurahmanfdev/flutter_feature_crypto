import 'dart:typed_data';

import 'package:crypto_vault/src/config/crypto_vault_ecdsa_key_options.dart';
import 'package:crypto_vault/src/internal/crypto_vault_ecdsa_hardware_key_default.dart';

/// ECDSA P-256 with a private key that never leaves the platform: Android
/// Keystore, or the iOS Secure Enclave.
///
/// Public keys are X.509 DER (91 bytes). Signatures are ECDSA with SHA-256 as
/// raw `r | s`, 64 bytes, on every platform (the form of JWS `ES256`).
///
/// Flow (this class): key generation and signing in secure hardware. On Android
/// the app chooses `hardwareLevel`. `deleteKey` works on Android only, and iOS
/// throws [UnimplementedError]. Every failure is thrown as a
/// `CryptoVaultException`.
/// Contract (your app): the identifier and which bytes are signed.
abstract class CryptoVaultEcdsaHardwareKey {
  factory CryptoVaultEcdsaHardwareKey() = CryptoVaultEcdsaHardwareKeyDefault;

  /// Makes a key under [identifier] and returns its public key. Throws
  /// `keyAlreadyExists` when the identifier is taken.
  Future<Uint8List> generateKey(
    String identifier, {
    required CryptoVaultEcdsaKeyOptions options,
  });

  Future<Uint8List> getPublicKey(String identifier);

  Future<Uint8List> sign({
    required String identifier,
    required Uint8List data,
  });

  /// Verifies with the public key under [identifier].
  Future<bool> verify({
    required String identifier,
    required Uint8List data,
    required Uint8List signature,
  });

  Future<bool> isKeyExist(String identifier);

  Future<void> deleteKey(String identifier);
}
