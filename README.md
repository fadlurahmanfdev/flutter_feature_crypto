# Crypto Vault

## 🙏 Support Me

If you find my apps, libraries, or plugins helpful and would like to support their development and maintenance, you can consider buying me a coffee:

- 🌍 [Support me on Ko-fi (Global)](https://ko-fi.com/fadlurahmanfdev)
- 🇮🇩 [Dukung saya di Trakteer (Indonesia)](https://trakteer.id/fadlurahmanfdev/tip)

---

Flutter cryptography library for AES, RSA, Ed25519 and X25519 key exchange. AES and RSA keys can be held by your code or kept inside Android Keystore (TEE or StrongBox).

## Platform support

| Feature | Android | iOS | Other |
|---|---|---|---|
| AES, software key (`CryptoVaultAes`) | ✅ | ✅ | ✅ pure Dart |
| AES, key store key (`CryptoVaultAesKeyStore`) | ✅ Android 7.0+ (API 24) | ❌ throws `UnimplementedError` | ❌ |
| RSA, software key (`CryptoVaultRsa`) | ✅ | ✅ | ✅ pure Dart |
| RSA, key store key (`CryptoVaultRsaKeyStore`) | ✅ Android 7.0+ (API 24) | ❌ throws `UnimplementedError` | ❌ |
| Ed25519, X25519 (software keys) | ✅ | ✅ | ✅ pure Dart |

The Android side uses [kotlin_feature_crypto](https://github.com/fadlurahmanfdev/kotlin_feature_crypto) 3.0.0 from Maven Central and needs JDK 17 or newer to build.

## Package

Add to `pubspec.yaml`:

```yaml
dependencies:
  crypto_vault: ^1.0.0
```

Import:

```dart
import 'package:crypto_vault/crypto_vault.dart';
```

## Architecture

```
lib/
  crypto_vault.dart          # public exports only
  src/
    aes/                     # AES, software and key store keys
    rsa/                     # RSA encryption and signing
    ed25519/                 # Ed25519 signing
    ec/                      # X25519 key exchange
    key_manager/             # key store operations for any algorithm
    common/                  # shared public types
    core/                    # configuration and errors
    platform/                # native bridge, never exported
pigeons/                     # Dart/Kotlin/Swift bridge definition
android/  ios/               # native plugin code
```

Public APIs use `CryptoVault{Algorithm}` classes with factory constructors that resolve to default implementations in `src/`, grouped by algorithm (`aes/`, `rsa/`, `ed25519/`, `ec/`). Ed25519 signing follows the `CryptoVaultSignature` contract.

## Quick start

```dart
final aes = CryptoVaultAes();
final aesKeyStore = CryptoVaultAesKeyStore();
final rsa = CryptoVaultRsa();
final rsaKeyStore = CryptoVaultRsaKeyStore();
final ed25519 = CryptoVaultEd25519();
final ec = CryptoVaultEc();
```

## AES

Data is passed as `Uint8List`. Convert text with `utf8` and `base64` from `dart:convert`.

| Mode | IV | Notes |
|---|---|---|
| `CryptoVaultAesMode.gcm` (default) | 12 bytes | Authenticated. The 16-byte tag is at the end of `encryptedBytes`. |
| `CryptoVaultAesMode.cbc` | 16 bytes | PKCS7 padding. Not authenticated; only for interoperating with CBC data. |

The IV is always generated for you. Store it next to the ciphertext; it is not secret.

Every AES failure is thrown as a `CryptoVaultException`. `CryptoVaultConfig` does not apply to AES.

### Software key

Your code holds the key, so you are responsible for storing it safely. Works on every platform.

```dart
final aes = CryptoVaultAes();

final key = aes.generateKey(); // 256 bits; keySize: 128 is also allowed

final encrypted = await aes.encrypt(
  key: key,
  plainText: utf8.encode('secret'),
);

final decrypted = await aes.decrypt(
  key: key,
  encrypted: encrypted.encryptedBytes,
  iv: encrypted.ivBytes,
);
print(utf8.decode(decrypted)); // secret
```

### Key store key (Android)

The key is created inside Android Keystore and never leaves it. You refer to it by an alias.

```dart
final keyStore = CryptoVaultAesKeyStore();

await keyStore.generateKey('notes'); // replaces any key under this alias

final encrypted = await keyStore.encrypt(
  alias: 'notes',
  plainText: utf8.encode('secret'),
);

final decrypted = await keyStore.decrypt(
  alias: 'notes',
  encrypted: encrypted.encryptedBytes,
  iv: encrypted.ivBytes,
);

await keyStore.isKeyExist('notes'); // true
await keyStore.deleteKey('notes');
```

Protect the key with options:

```dart
final strongBox = await CryptoVaultKeyManager().isStrongBoxSupported();

await keyStore.generateKey(
  'notes',
  options: CryptoVaultAesKeyOptions(
    keySize: 256,
    mode: CryptoVaultAesMode.gcm, // the key only works with this mode
    strongBoxBacked: strongBox,
    userAuthenticationValiditySeconds: 30,
  ),
);
```

With `userAuthenticationValiditySeconds`, the user must have authenticated (a device unlock, or a strong biometric prompt) within that many seconds. This library shows no prompt and fails with `userNotAuthenticated`. Keys that require authentication on every single use are not supported.

On iOS every method throws `UnimplementedError`.

## RSA

Keys and data are `Uint8List`. Public keys are X.509 DER and private keys PKCS#8 DER. Key sizes are 2048, 3072 or 4096 bits. Every RSA failure is thrown as a `CryptoVaultException`.

| Padding | Values |
|---|---|
| Encryption | `CryptoVaultRsaEncryptionPadding.oaepSha256` (default, MGF1 with SHA-1), `pkcs1` |
| Signature, over SHA-256 | `CryptoVaultRsaSignaturePadding.pss` (default, 32-byte salt), `pkcs1` |

RSA only encrypts short messages: at most 190 bytes with `oaepSha256` and 245 with `pkcs1` for a 2048-bit key. Encrypt large data with AES and use RSA for the AES key.

### Software key

Pure Dart. Your code holds the private key.

```dart
final rsa = CryptoVaultRsa();
final data = utf8.encode('secret');

final keyPair = await rsa.generateKey(); // keySize: 2048

final encrypted = await rsa.encrypt(
  publicKey: keyPair.publicKeyBytes,
  plainText: data,
);
final decrypted = await rsa.decrypt(
  privateKey: keyPair.privateKeyBytes,
  encrypted: encrypted,
);

final signature = await rsa.sign(
  privateKey: keyPair.privateKeyBytes,
  data: data,
);
final verified = await rsa.verify(
  publicKey: keyPair.publicKeyBytes,
  data: data,
  signature: signature,
);
```

`verify` returns `false` for a signature that does not match. Key generation and private key operations run on another isolate, except on web.

The Dart implementation is not constant-time. Prefer a key store key for a sensitive private key, especially where an attacker can measure how long many operations take.

### Key store key (Android)

The private key is created inside Android Keystore and never leaves it.

```dart
final keyStore = CryptoVaultRsaKeyStore();

// Replaces any key under this alias and returns the public key.
final publicKey = await keyStore.generateKey('signing');

final signature = await keyStore.sign(alias: 'signing', data: data);
final verified = await CryptoVaultRsa().verify(
  publicKey: publicKey,
  data: data,
  signature: signature,
);

final encrypted = await keyStore.encrypt(alias: 'signing', plainText: data);
final decrypted = await keyStore.decrypt(
  alias: 'signing',
  encrypted: encrypted,
);

await keyStore.getPublicKey('signing');
await keyStore.isKeyExist('signing');
await keyStore.deleteKey('signing');
```

A key only works with the paddings it was generated with:

```dart
await keyStore.generateKey(
  'signing',
  options: const CryptoVaultRsaKeyOptions(
    keySize: 3072,
    encryptionPadding: CryptoVaultRsaEncryptionPadding.oaepSha256,
    signaturePadding: CryptoVaultRsaSignaturePadding.pss,
    strongBoxBacked: false,
    userAuthenticationValiditySeconds: 30,
  ),
);
```

User authentication works as described for AES. On iOS every method throws `UnimplementedError`.

## Ed25519

### Generate key

```dart
final cryptoVaultEd25519 = CryptoVaultEd25519();
final key = cryptoVaultEd25519.generateKey();
```

### Sign and verify

```dart
final signature = cryptoVaultEd25519.generateSignature(
  encodedPrivateKey: key.privateKey,
  plainText: plainText,
);

final verified = cryptoVaultEd25519.verifySignature(
  encodedPublicKey: key.publicKey,
  encodedSignature: signature!,
  plainText: plainText,
);
```

**Possible exceptions**
- `generateSignature`: by default returns `null` on failure; with `CryptoVaultConfig.throwOnError = true` throws `CryptoVaultException` with code `operationFailed`.
- `verifySignature` / `verifySignatureUsingPrivateKey`: by default returns `false` on failure; with `CryptoVaultConfig.throwOnError = true` throws `CryptoVaultException` with code `operationFailed`.

## EC (X25519 key exchange)

### Generate key pair

```dart
final cryptoVaultEc = CryptoVaultEc();
final key = await cryptoVaultEc.generateKeyPair();
```

**Possible exceptions**
- Always throws `CryptoVaultException` with code `operationFailed` on failure (includes `trace`).

### Shared secret

```dart
final secret = await cryptoVaultEc.generateSharedSecret(
  encodedPrivateKey: 'our encoded private key',
  peerEncodedPublicKey: 'peer encoded public key',
);
```

**Possible exceptions**
- Always throws `CryptoVaultException` with code `operationFailed` on failure (includes `trace`).

## Errors

`CryptoVaultException.code` is a `CryptoVaultErrorCode`:

| Code | Meaning |
|---|---|
| `strongBoxNotSupported` | StrongBox is not available |
| `invalidKeySize` | AES allows 128 or 256, RSA 2048, 3072 or 4096 |
| `invalidKeyAlias` | The alias is blank |
| `invalidKey` | Key bytes have the wrong length or format |
| `invalidArgument` | Another argument is out of range, or the input is malformed |
| `keyPermanentlyInvalidated` | Generate the key again |
| `userNotAuthenticated` | Authenticate the user first |
| `integrityCheckFailed` | GCM data was changed, or the key is wrong |
| `keyTypeMismatch` | The alias holds another type of key |
| `keyNotFound` | Nothing is stored under the alias |
| `algorithmNotSupported` | The OS version is too old |
| `operationFailed` | An Ed25519 or X25519 operation failed |
| `unknown` | Anything else; see `message` |

## Debugging Ed25519 failures

Ed25519 returns `null`/`false` on failure by default. To make them throw instead, enable:

```dart
CryptoVaultConfig.throwOnError = true;
```

You can also observe failures without throwing:

```dart
CryptoVaultConfig.onError = (e) {
  // Send to crash reporting, logs, etc.
};
```

## Public types

| Type | Purpose |
|------|---------|
| `CryptoVaultAes` | AES with a software key |
| `CryptoVaultAesKeyStore` | AES with a key store key |
| `CryptoVaultKeyManager` | StrongBox support check |
| `CryptoVaultAesKeyOptions` | Key store key options |
| `CryptoVaultEncryptedData` | Ciphertext and IV |
| `CryptoVaultAesMode` | GCM or CBC |
| `CryptoVaultErrorCode` | Failure reason |
| `CryptoVaultRsa` | RSA with a software key |
| `CryptoVaultRsaKeyStore` | RSA with a key store key |
| `CryptoVaultRsaKeyOptions` | Key store key options |
| `CryptoVaultKeyPair` | Public and private key bytes |
| `CryptoVaultEd25519` | Ed25519 signing |
| `CryptoVaultEc` | X25519 key exchange |
| `CryptoVaultSignature` | Ed25519 sign/verify contract |
| `CryptoKey` | Ed25519 and X25519 key pair |
| `CryptoVaultException` | Domain errors |
| `CryptoVaultRsaEncryptionPadding` | RSA encryption padding |
| `CryptoVaultRsaSignaturePadding` | RSA signature padding |

## Upgrading to 1.0.0

This release is not source compatible.

- AES keys, IVs, plaintext and ciphertext are `Uint8List` instead of `String`.
- `getKey(size)` is now `generateKey(keySize:)` and takes bits (128 or 256). 192-bit keys are no longer supported.
- `getIVKey()` is gone. `encrypt` generates the IV and returns it with the ciphertext.
- `encrypt` and `decrypt` are asynchronous and throw instead of returning `null`.
- The default mode is GCM, not CBC. To read data written by 0.x:

```dart
final plain = await CryptoVaultAes().decrypt(
  key: utf8.encode(oldKey),
  iv: utf8.encode(oldIv),
  encrypted: base64.decode(oldEncrypted),
  mode: CryptoVaultAesMode.cbc,
);
```

  Data encrypted with a 24-character (192-bit) key cannot be read by 1.0.0; decrypt it before upgrading.
- `CryptoVaultException.code` is a `CryptoVaultErrorCode` instead of a `String`.
- `CryptoVaultAesDefault` is no longer exported; use `CryptoVaultAes()`.
- RSA keys, data and signatures are `Uint8List` (DER keys) instead of PEM and base64 strings. All methods are asynchronous and throw on failure.
- `generateSignature` / `verifySignature` are now `sign` / `verify`, and signatures default to PSS.
- `CryptoVaultRsaEncoding` and `CryptoVaultRsaDigest` are replaced by the two padding enums.
- A 0.x PEM key still works once you remove the header lines and decode it:

```dart
Uint8List pemToDer(String pem) => base64.decode(
      pem.split('\n').where((line) => !line.startsWith('-----')).join().trim(),
    );
```

- 0.x `pkcs1` ciphertext and signatures are read with the `pkcs1` padding. 0.x `oaep` ciphertext cannot be read, because it used other hashes; decrypt it before upgrading.
- The package is now a Flutter plugin.

## License

See [LICENSE](LICENSE).
