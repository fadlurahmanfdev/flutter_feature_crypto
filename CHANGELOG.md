## 1.0.0

Breaking release. See "Upgrading to 1.0.0" in the README.

### Add
- AES keys kept in Android Keystore with `CryptoVaultAesKeyStore` (StrongBox and user authentication options), backed by `com.fadlurahmanfdev:crypto_vault:3.0.0`
- `CryptoVaultKeyManager.isStrongBoxSupported`
- RSA keys kept in Android Keystore with `CryptoVaultRsaKeyStore`
- `CryptoVaultKeyPair`
- iOS placeholder that throws `UnimplementedError`

### Changed
- the package is now a Flutter plugin
- AES with software keys uses raw bytes, defaults to GCM, generates the IV, is asynchronous and always throws on failure
- `CryptoVaultException.code` is now the `CryptoVaultErrorCode` enum
- RSA with software keys uses DER bytes, is asynchronous, always throws on failure and signs with PSS by default

### Removed
- AES `getKey`, `getIVKey`, 192-bit keys and the `CryptoVaultAesDefault` export
- `CryptoVaultRsaEncoding`, `CryptoVaultRsaDigest` and the `CryptoVaultRsaDefault` export
- `basic_utils`, `encrypt` and `rsa_encrypt` dependencies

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
