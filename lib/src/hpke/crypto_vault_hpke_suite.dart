/// The key encapsulation used by HPKE. Both suites use HKDF-SHA256 and
/// AES-256-GCM. Sender and recipient must use the same suite.
enum CryptoVaultHpkeSuite {
  /// DHKEM(X25519, HKDF-SHA256), RFC 9180. Works everywhere.
  x25519,

  /// X-Wing: X25519 together with ML-KEM-768, which also protects against
  /// future quantum computers. Android only: 17, or 12+ with SDK extension 22.
  /// X-Wing is still an IETF draft.
  xWing,
}
