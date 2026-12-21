/// Whether using an iOS key asks the user. The system checks it on every use.
/// Any level other than [none] needs a Secure Enclave, so creating the key fails
/// with `algorithmNotSupported` on a device without one.
enum CryptoVaultIosUserAuthentication {
  /// Using the key asks for nothing.
  none,

  /// Using the key asks for Face ID, Touch ID or the device passcode.
  userPresence,

  /// Using the key asks for the biometrics enrolled when the key was created.
  /// A change in the enrolled biometrics invalidates the key, and data it
  /// protected can never be opened again.
  biometryCurrentSet,
}
