enum CryptoVaultRsaSignaturePadding {
  /// RSASSA-PSS with SHA-256 and a 32-byte salt.
  pss,

  /// RSASSA-PKCS1-v1_5 with SHA-256.
  pkcs1,
}
