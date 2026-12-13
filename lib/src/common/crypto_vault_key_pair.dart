import 'dart:typed_data';

/// A software key pair as DER bytes. Your code is responsible for protecting
/// [privateKeyBytes].
class CryptoVaultKeyPair {
  /// X.509 SubjectPublicKeyInfo DER.
  final Uint8List publicKeyBytes;

  /// PKCS#8 DER.
  final Uint8List privateKeyBytes;

  const CryptoVaultKeyPair({
    required this.publicKeyBytes,
    required this.privateKeyBytes,
  });
}
