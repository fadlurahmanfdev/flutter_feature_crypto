/// AES block mode.
enum CryptoVaultAesMode {
  /// AES/GCM/NoPadding, 12-byte IV. Authenticated; use this unless you must
  /// interoperate with CBC data.
  gcm,

  /// AES/CBC/PKCS7Padding, 16-byte IV. Not authenticated: changes to the
  /// ciphertext are not detected reliably.
  cbc,
}
