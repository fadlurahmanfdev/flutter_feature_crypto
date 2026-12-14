import 'dart:typed_data';

/// A software key pair as bytes. Your code is responsible for protecting
/// [privateKeyBytes].
///
/// | Algorithm | Public key | Private key |
/// |---|---|---|
/// | RSA, EC P-256 | X.509 SubjectPublicKeyInfo DER | PKCS#8 DER |
/// | Ed25519 | 32 raw bytes | 32-byte seed (RFC 8032) |
/// | X25519, HPKE `x25519` | 32 raw bytes | 32 raw bytes (RFC 7748) |
/// | HPKE `xWing` | 1216 raw bytes | 32-byte seed |
class CryptoVaultKeyPair {
  final Uint8List publicKeyBytes;
  final Uint8List privateKeyBytes;

  const CryptoVaultKeyPair({
    required this.publicKeyBytes,
    required this.privateKeyBytes,
  });
}
