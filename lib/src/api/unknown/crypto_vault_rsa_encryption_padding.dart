enum CryptoVaultRsaEncryptionPadding {
  /// OAEP with SHA-256, MGF1 with SHA-1 (the combination Android Keystore
  /// supports).
  oaepSha256,

  /// RSAES-PKCS1-v1_5. Only for interoperating with systems that require it.
  pkcs1,
}
