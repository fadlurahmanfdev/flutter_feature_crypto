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
