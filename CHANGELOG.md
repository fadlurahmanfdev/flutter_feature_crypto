## 2.0.0

Major release for AES, Ed25519 and key agreement. No compatibility with 1.x for these. Based on `com.fadlurahmanfdev:crypto_vault:4.0.0` (Android) and `swift_feature_crypto` (iOS).

### Add
- iOS `CryptoVaultAesHardwareKey`: a Secure Enclave P-256 key from `swift_feature_crypto` wraps the AES key, and only the wrapped bytes are kept in the Keychain
- `aad` on every AES call, and one payload `nonce | cipher text | tag` on every platform, with no version byte
- `CryptoVaultAesAndroidKeyOptions` and `CryptoVaultAesIosKeyOptions` for settings that one platform has. The iOS fields (`userAuthentication`, `dataAccessibility`) are required, because the Swift library has no defaults, and `CryptoVaultAesKeyOptions.ios` is required for the same reason. The Secure Enclave is always required on iOS, so there is no `requireHardware` field
- `CryptoVaultIosUserAuthentication` and `CryptoVaultIosDataAccessibility`
- `CryptoVaultErrorCode.keyAlreadyExists`
- Ed25519 `CryptoVaultEd25519HardwareKey` on Android 13+ and on iOS. The iOS key is a seed that a Secure Enclave P-256 key wraps, and only the wrapped bytes are kept in the Keychain
- `CryptoVaultEd25519KeyOptions` and `CryptoVaultEd25519AndroidKeyOptions`. Android fields are nullable so the Android library defaults apply. iOS has no setting that the app can set
- `CryptoVaultP256` (software, in Dart) and `CryptoVaultP256HardwareKey` for P-256 key agreement. The hardware key is a Secure Enclave key on iOS and a StrongBox key on Android 12+. The public key is X.509 (91 bytes) on both platforms
- `CryptoVaultP256KeyOptions`, `CryptoVaultP256AndroidKeyOptions` (`hardwareLevel` is required, and `trustedEnvironment` throws `algorithmNotSupported` until the Android library can enforce it) and `CryptoVaultAndroidHardwareLevel`
- `CryptoVaultX25519HardwareKey` (Android 13+ and iOS), `CryptoVaultX25519KeyOptions` and `CryptoVaultX25519AndroidKeyOptions`. `getPublicKey` works on Android only

- HPKE through `HpkeHostApi` on Android (`CryptoVaultHPKE`) and iOS 17+ (`HPKECipher` and `HPKEKeyPair`): X25519 on both, X-Wing on Android
- `CryptoVaultHpkeKeyPair` with `dispose()`. The private key stays inside it
- `CryptoVaultRsaOaep` (encrypt, decrypt) and `CryptoVaultRsaPss` (sign, verify), in place of `CryptoVaultRsa`
- Removed: `CryptoVaultRsa`, PKCS#1 v1.5, `CryptoVaultRsaKeyStore` and the RSA padding enums
- `CryptoVaultRsaOaepHardwareKey` (Android 15+, iOS) and `CryptoVaultRsaPssHardwareKey`
- RSA-OAEP uses MGF1 with SHA-256. Data encrypted with MGF1 SHA-1 does not open
- The hardware key classes that use the Keychain take an optional `iosService`
- `CryptoVaultKeyManager.deleteKey` deletes any hardware key on Android and iOS. The hardware key classes no longer have `deleteKey`
- `CryptoVaultKeyManager.isStrongBoxSupported` is now `isHardwareKeySupported`, and `getKeyProtectionLevel` is new (Android only)
- `CryptoVaultEc` is renamed `CryptoVaultEcdsa`, and its signatures are raw `r | s` (64 bytes) instead of DER. `CryptoVaultEcKeyStore` is replaced by `CryptoVaultEcdsaHardwareKey`
- `CryptoVaultP256` and `CryptoVaultP256HardwareKey` are renamed `CryptoVaultEcdh` and `CryptoVaultEcdhHardwareKey`, and their option classes follow

### Changed
- AES is AES-256-GCM only; `encrypt` returns the payload and `decrypt` takes it
- `aad` is required and may be empty
- `CryptoVaultAesKeyOptions` has no shared fields. `userAuthenticationValiditySeconds` moved to `CryptoVaultAesAndroidKeyOptions`, which now requires `hardwareLevel` (`strongBox`, or `trustedEnvironment` that throws `algorithmNotSupported` until the Android library can enforce it) in place of `strongBoxBacked`. The other Android fields are nullable so the Android library defaults apply
- iOS user authentication is checked on every use. The validity window is gone
- `CryptoVaultAesKeyStore` is renamed `CryptoVaultAesHardwareKey`, and `generateKey` on an existing alias throws instead of replacing the key
- the Android AES hardware key uses `crypto_vault:4.0.0`; the other Android key store algorithms throw `UnimplementedError` until they move to the 4.0.0 API
- the iOS minimum is 16.0, and the iOS code needs Swift Package Manager
- `CryptoVaultEd25519KeyStore` is renamed `CryptoVaultEd25519HardwareKey`. `generateKey` takes `options` instead of `userAuthenticationValiditySeconds`, and it throws `keyAlreadyExists` instead of replacing a key
- `CryptoVaultX25519.deriveAesKey` takes a required `salt`, which may be empty, and `info` may be empty. Both sides still pass the same bytes
- `CryptoVaultX25519KeyStore` is renamed `CryptoVaultX25519HardwareKey`, and `generateKey` takes `options` and throws `keyAlreadyExists` instead of replacing a key
- `CryptoVaultEc` and `CryptoVaultEcKeyStore` keep signing only until the ECDSA phase
- HPKE `generateKey` returns a `CryptoVaultHpkeKeyPair`, and `decrypt` takes `keyPair` and uses its suite. `info` may be empty. `isSupported` is `false` for X-Wing on iOS, and below iOS 17 every HPKE call except `isSupported` throws `algorithmNotSupported`
- `CryptoVaultEd25519` refuses data over 16 MiB (`invalidArgument`). `verify` throws `invalidKey` for a public key that is not a canonical point or has small order, and returns `false` for a signature whose `R` half has small order

### Removed
- `CryptoVaultAesMode` (CBC), `CryptoVaultEncryptedData`, 128-bit keys and the separate IV
- `CryptoVaultEd25519KeyStore.verify`. Pass the public key to `CryptoVaultEd25519.verify`
- `CryptoVaultX25519.generateSharedSecret`. The raw secret is not a key, so no API returns it
- ECIES (`CryptoVaultEc.encrypt` and `decrypt`) and `deriveAesKey` of `CryptoVaultEc` and `CryptoVaultEcKeyStore`. Use `CryptoVaultP256` and `CryptoVaultP256HardwareKey`
- the hand-written HKDF for X25519 and EC. The `cryptography` package does it now
- the pure Dart X25519 HPKE, its key schedule and the hand-written HKDF
- the version byte of the AES payload, and `invalidateOnBiometryChange` (use `CryptoVaultIosUserAuthentication.biometryCurrentSet`)

## 1.0.0

Breaking release. See "Upgrading to 1.0.0" in the README.

### Add
- AES keys kept in Android Keystore with `CryptoVaultAesKeyStore` (StrongBox and user authentication options), backed by `com.fadlurahmanfdev:crypto_vault:3.1.0`
- `CryptoVaultKeyManager.isStrongBoxSupported`
- RSA keys kept in Android Keystore with `CryptoVaultRsaKeyStore`
- `CryptoVaultKeyPair`
- HPKE (RFC 9180) with `CryptoVaultHpke`: X25519 in Dart, X-Wing on supported Android versions
- X25519 with software keys (`CryptoVaultX25519`) and Android Keystore keys (`CryptoVaultX25519KeyStore`, Android 13+)
- EC P-256 with software keys (`CryptoVaultEc`) and Android Keystore keys (`CryptoVaultEcKeyStore`): signing, ECIES and key agreement
- Ed25519 keys kept in Android Keystore (Android 13+) with `CryptoVaultEd25519KeyStore`
- iOS placeholder that throws `UnimplementedError`

### Changed
- the package is now a Flutter plugin
- AES with software keys uses raw bytes, defaults to GCM, generates the IV, is asynchronous and always throws on failure
- `CryptoVaultException.code` is now the `CryptoVaultErrorCode` enum
- RSA with software keys uses DER bytes, is asynchronous, always throws on failure and signs with PSS by default
- Ed25519 with software keys uses raw bytes, a 32-byte private key, is asynchronous and always throws on failure
- `CryptoVaultEc` is now EC P-256; its X25519 key exchange moved to `CryptoVaultX25519` with raw bytes

### Removed
- AES `getKey`, `getIVKey`, 192-bit keys and the `CryptoVaultAesDefault` export
- `CryptoVaultRsaEncoding`, `CryptoVaultRsaDigest` and the `CryptoVaultRsaDefault` export
- `CryptoVaultConfig`, `CryptoVaultSignature` and the `CryptoVaultEd25519Default` export
- `CryptoKey` and the `CryptoVaultEcDefault` export
- `basic_utils`, `encrypt`, `rsa_encrypt` and `ed25519_edwards` dependencies

## 0.1.0

### Changed
- refactor to clean architecture under `lib/src`
- rename public APIs from `*Repository` to `CryptoVault*` (`CryptoVaultAes`, `CryptoVaultRsa`, etc.)
- rename enums to `CryptoVaultRsaEncoding` and `CryptoVaultRsaDigest`
- add `CryptoVaultSignature` base contract for RSA and Ed25519 signing

## 0.0.6

### Add
- add key exchange implementation

## 0.0.5

### Changed
- change dependency sdk flutter version

## 0.0.4

### Changed
- update docs
- change example to homepage

## 0.0.3

### Changed
- fix minor to get pub point better
- change min dart sdk version


## 0.0.2

### Fix
- fix requirement docs

## 0.0.1

### Add
- initial
