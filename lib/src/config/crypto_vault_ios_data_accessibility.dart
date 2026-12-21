/// When an iOS Keychain item can be read. Items stay on this device and never
/// sync.
enum CryptoVaultIosDataAccessibility {
  /// Readable only while the device is unlocked.
  whenUnlockedThisDeviceOnly,

  /// Readable from the first unlock after a restart, also while the device is
  /// locked again. Use it for work that runs in the background.
  afterFirstUnlockThisDeviceOnly,
}
