import 'dart:typed_data';

/// Result of an AES encryption. Both fields are needed to decrypt.
/// The IV is not secret.
class CryptoVaultEncryptedData {
  /// The ciphertext. In GCM mode it ends with the 16-byte authentication tag.
  final Uint8List encryptedBytes;

  /// The initialization vector that was generated for this encryption.
  final Uint8List ivBytes;

  const CryptoVaultEncryptedData({
    required this.encryptedBytes,
    required this.ivBytes,
  });
}
