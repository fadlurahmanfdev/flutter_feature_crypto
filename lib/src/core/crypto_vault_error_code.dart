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

  /// Authenticated decryption failed: the data was changed, or the key or aad is wrong.
  integrityCheckFailed,

  /// A key already exists under the alias. Delete it first to replace it.
  keyAlreadyExists,

  /// The alias holds a key of another type.
  keyTypeMismatch,

  /// Nothing is stored under the alias.
  keyNotFound,

  /// The algorithm needs a newer OS version.
  algorithmNotSupported,

  /// Any other failure. See the message.
  unknown,
}
