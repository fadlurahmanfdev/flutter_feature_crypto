## 0.1.0

### Changed
- The minimum iOS version is 13.0 (was 16.0).
- iOS uses `swift_feature_crypto` 0.1.0.
- On iOS below 14, `generateKey` and `deriveAesKey` of the ECDH and X25519 hardware keys throw `algorithmNotSupported`.
- Documentation fix: an HPKE key pair on iOS opens more than once, the same as on Android. 0.0.1 said it opens once. Your app rejects replays.

## 0.0.1

First release. Android uses `com.fadlurahmanfdev:crypto_vault:4.0.0` and iOS uses `swift_feature_crypto` 0.0.1 through Swift Package Manager. iOS 16.0 or later, Android 7.0 (API 24) or later.

### Add
- AES-256-GCM with `aad`: `CryptoVaultAes` and `CryptoVaultAesHardwareKey`
- RSA-OAEP and RSA-PSS: `CryptoVaultRsaOaep`, `CryptoVaultRsaPss`, `CryptoVaultRsaOaepHardwareKey` and `CryptoVaultRsaPssHardwareKey`
- ECDSA P-256: `CryptoVaultEcdsa` and `CryptoVaultEcdsaHardwareKey`
- Ed25519: `CryptoVaultEd25519` and `CryptoVaultEd25519HardwareKey`
- P-256 key agreement: `CryptoVaultEcdh` and `CryptoVaultEcdhHardwareKey`
- X25519 key agreement: `CryptoVaultX25519` and `CryptoVaultX25519HardwareKey`
- HPKE: `CryptoVaultHpke`, X25519 on Android and iOS 17+, X-Wing on supported Android versions
- `CryptoVaultKeyManager` to check hardware support, read the protection level (Android) and delete hardware keys
- `CryptoVaultException` with `CryptoVaultErrorCode`
