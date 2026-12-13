/// Stable failure reasons carried by `CryptoVaultException`.
enum CryptoVaultErrorCode {
  /// StrongBox was requested but is not available for this device.
  strongBoxNotSupported,

  /// The key size is not supported.
  invalidKeySize,

  /// The key store alias is blank.
  invalidKeyAlias,

  /// Key bytes could not be used as the expected key.
  invalidKey,

  /// Another argument is out of range, or the input is malformed.
  invalidArgument,

  /// The key store key was invalidated and must be generated again.
  keyPermanentlyInvalidated,

  /// The key store key needs the user to authenticate first.
  userNotAuthenticated,

  /// Authenticated decryption failed: the data was changed, or the key is wrong.
  integrityCheckFailed,

  /// The alias holds a key of another type.
  keyTypeMismatch,

  /// Nothing is stored under the alias.
  keyNotFound,

  /// The algorithm needs a newer OS version.
  algorithmNotSupported,

  /// An RSA, Ed25519 or X25519 operation failed.
  operationFailed,

  /// Any other failure. See the message.
  unknown,
}
