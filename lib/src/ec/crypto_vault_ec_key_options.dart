/// Options for an EC key kept in the platform key store.
class CryptoVaultEcKeyOptions {
  /// Keep the key in StrongBox (Android 9+).
  final bool strongBoxBacked;

  /// `null` means no user authentication. A positive value lets the private key
  /// be used for that many seconds after the user unlocks with biometrics or the
  /// device credential. No prompt is shown by this library.
  final int? userAuthenticationValiditySeconds;

  const CryptoVaultEcKeyOptions({
    this.strongBoxBacked = false,
    this.userAuthenticationValiditySeconds,
  });
}
