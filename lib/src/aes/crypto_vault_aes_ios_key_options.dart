/// AES key settings that only iOS has.
class CryptoVaultAesIosKeyOptions {
  /// The key stops working when the enrolled biometrics change
  /// (`.biometryCurrentSet`). Only has an effect together with
  /// `userAuthenticationValiditySeconds`.
  final bool invalidateOnBiometryChange;

  const CryptoVaultAesIosKeyOptions({this.invalidateOnBiometryChange = false});
}
