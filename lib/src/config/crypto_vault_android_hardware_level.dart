/// The level of secure hardware that an Android key must live in.
///
/// The app chooses it, because neither native library has a default. iOS has one
/// level only, the Secure Enclave, so this type is an Android option.
enum CryptoVaultAndroidHardwareLevel {
  /// Only StrongBox, a separate secure chip. A device without it fails with
  /// `algorithmNotSupported` and no key is made. Not every device has StrongBox.
  strongBox,

  /// The trusted execution environment: the key is not asked to be in
  /// StrongBox.
  ///
  /// The Android library cannot refuse a software key yet. Check
  /// `CryptoVaultKeyManager.isHardwareKeySupported` before you make the key.
  trustedEnvironment,
}
