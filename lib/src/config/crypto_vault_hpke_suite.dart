/// The key encapsulation used by HPKE. Both suites use base mode, HKDF-SHA256 and
/// AES-256-GCM. Sender and recipient must use the same suite, and the plugin never
/// switches suite by itself.
enum CryptoVaultHpkeSuite {
  /// DHKEM(X25519, HKDF-SHA256), RFC 9180. Public key and `enc` are 32 bytes.
  /// Needs Android API 24 or later, or iOS 17 or later.
  x25519,

  /// X-Wing: X25519 together with ML-KEM-768, which also protects against future
  /// quantum computers. Public key 1216 bytes, `enc` 1120 bytes. Android only:
  /// 17, or 12+ with SDK extension 22. iOS has no X-Wing. X-Wing is still an IETF
  /// draft.
  xWing,
}
