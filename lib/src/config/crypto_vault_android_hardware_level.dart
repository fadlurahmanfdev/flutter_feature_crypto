/// The level of secure hardware that an Android key must live in.
///
/// The app chooses it, because neither native library has a default. iOS has one
/// level only, the Secure Enclave, so this type is an Android option.
enum CryptoVaultAndroidHardwareLevel {
  /// Only StrongBox, a separate secure chip. A device without it fails with
  /// `algorithmNotSupported` and no key is made. Not every device has StrongBox.
  strongBox,

  /// Any secure hardware, the trusted execution environment or StrongBox, and
  /// never software.
  ///
  /// Not available yet: the Android library cannot enforce it, so the call fails
  /// with `algorithmNotSupported`. Use [strongBox] until it can.
  trustedEnvironment,
}
