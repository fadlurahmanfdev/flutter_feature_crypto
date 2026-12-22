# Crypto Vault

## 🙏 Support Me

If you find my apps, libraries, or plugins helpful and would like to support their development and maintenance, you can consider buying me a coffee:

- 🌍 [Support me on Ko-fi (Global)](https://ko-fi.com/fadlurahmanfdev)
- 🇮🇩 [Dukung saya di Trakteer (Indonesia)](https://trakteer.id/fadlurahmanfdev/tip)

---

Flutter cryptography library for AES, RSA, EC P-256, Ed25519, X25519 and HPKE. Keys can be held by your code or kept by the platform: Android Keystore (TEE, or StrongBox for AES, RSA and EC), and for AES and Ed25519 also the iOS Secure Enclave. HPKE runs in the native libraries, and its key pair is opaque.

## Platform support

| Feature | Android | iOS | Other |
|---|---|---|---|
| AES, software key (`CryptoVaultAes`) | ✅ | ✅ | ✅ pure Dart |
| AES, hardware key (`CryptoVaultAesHardwareKey`) | ✅ Android 7.0+ (API 24) | ✅ iOS 16+, on a device with a Secure Enclave | ❌ |
| RSA, software key (`CryptoVaultRsa`) | ✅ | ✅ | ✅ pure Dart |
| RSA, key store key (`CryptoVaultRsaKeyStore`) | ✅ Android 7.0+ (API 24) | ❌ throws `UnimplementedError` | ❌ |
| Ed25519, software key (`CryptoVaultEd25519`) | ✅ | ✅ | ✅ pure Dart |
| Ed25519, hardware key (`CryptoVaultEd25519HardwareKey`) | ✅ Android 13+ (API 33) | ✅ iOS 16+, on a device with a Secure Enclave | ❌ |
| EC P-256 signing, software key (`CryptoVaultEc`) | ✅ | ✅ | ✅ pure Dart |
| EC P-256 signing, key store key (`CryptoVaultEcKeyStore`) | ✅ Android 7.0+ | ❌ throws `UnimplementedError` | ❌ |
| P-256 key agreement, software key (`CryptoVaultP256`) | ✅ | ✅ | ✅ pure Dart |
| P-256 key agreement, hardware key (`CryptoVaultP256HardwareKey`) | ✅ Android 12+ (API 31), StrongBox only | ✅ iOS 16+, on a device with a Secure Enclave | ❌ |
| X25519, software key (`CryptoVaultX25519`) | ✅ | ✅ | ✅ pure Dart |
| X25519, Android key store key (`CryptoVaultX25519AndroidKeyStore`) | ✅ Android 13+ (API 33) | ❌ throws `algorithmNotSupported` | ❌ |
| HPKE X25519 (`CryptoVaultHpke`) | ✅ | ✅ iOS 17+ | ❌ native |
| HPKE X-Wing (`CryptoVaultHpke`) | ✅ Android 17, or 12+ with SDK extension 22 | ❌ not supported | ❌ |

The Android side uses [kotlin_feature_crypto](https://github.com/fadlurahmanfdev/kotlin_feature_crypto) 3.1.0 from Maven Central and needs JDK 17 or newer to build.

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
    api/                     # classes you call (AES so far)
    config/                  # options you pass in (AES so far)
    internal/                # implementations, never exported (AES so far)
    rsa/                     # RSA encryption and signing
    ec/                      # EC P-256 signing, encryption and key agreement
    model/                   # public models (the HPKE key pair)
    key_manager/             # key store operations for any algorithm
    common/                  # shared public types
    core/                    # errors
    platform/                # native bridge, never exported
pigeons/                     # Dart/Kotlin/Swift bridge definition
android/  ios/               # native plugin code
```

Public APIs use `CryptoVault{Algorithm}` classes with factory constructors that resolve to default implementations in `src/`, grouped by algorithm (`rsa/`, `ec/`). AES and Ed25519 already use the `api/`, `config/` and `internal/` folders.

## Quick start

```dart
final aes = CryptoVaultAes();
final aesHardwareKey = CryptoVaultAesHardwareKey();
final rsa = CryptoVaultRsa();
final rsaKeyStore = CryptoVaultRsaKeyStore();
final ed25519 = CryptoVaultEd25519();
final ed25519HardwareKey = CryptoVaultEd25519HardwareKey();
final ec = CryptoVaultEc();
final ecKeyStore = CryptoVaultEcKeyStore();
final x25519 = CryptoVaultX25519();
final x25519KeyStore = CryptoVaultX25519AndroidKeyStore();
final p256 = CryptoVaultP256();
final p256HardwareKey = CryptoVaultP256HardwareKey();
final hpke = CryptoVaultHpke();
```

## Which one do I use?

| You want to | Use |
|---|---|
| Encrypt your own data | AES |
| Encrypt to someone's public key | HPKE |
| Prove who sent something | Ed25519, or EC P-256 / RSA for systems that need them |
| Agree on a session key with a peer | X25519, or P-256 |

Use a key store key for anything long-lived on Android. The EC code in pure Dart is not constant time, so prefer `CryptoVaultEcKeyStore` for long-lived EC signing keys and `CryptoVaultP256HardwareKey` for long-lived P-256 agreement keys.

## AES

AES-256-GCM only. Data is passed as `Uint8List`. Convert text with `utf8` and `base64` from `dart:convert`.

Every `encrypt` returns one payload, the same on Android, iOS and in pure Dart. It is the standard AES-256-GCM form and has no version or key ID. Any AES-256-GCM library can open it:

```text
| nonce (12) | cipher text (n) | tag (16) |
```

- The nonce is made for you. You never pass one in, and it is never reused.
- `aad` is a required argument and may be empty. It is context your app chooses, such as `com.example.notes/v1/note/42`. It is not secret and not stored in the payload, but `decrypt` needs the same bytes. A payload made for one `aad` cannot be opened with another. The plugin passes it through and never adds to it.
- A version, a key ID and a label are your app's choice. Put them in your own header around the payload, and bind the key ID into `aad`. The example app shows one layout.
- On Android and in `CryptoVaultAes`, one message holds at most 16 MiB (`invalidArgument`). The iOS hardware key has no limit, so a payload over 16 MiB made on iOS is refused by the other two. Split bigger data into chunks and put the chunk index and a "last chunk" flag into the `aad` of each chunk.
- A random 96-bit nonce is safe for about 2^32 messages per key. Count your messages and change the key before that.
- Use one key for one purpose. Never use a password as a key; derive a key from it first.
- Every failure to open a payload (too short, changed byte, wrong key, wrong `aad`) throws `integrityCheckFailed` with the same message, on purpose.

Every AES failure is thrown as a `CryptoVaultException`.

### Software key

Your code holds the key, so you are responsible for storing it safely. Works on every platform.

```dart
final aes = CryptoVaultAes();
final aad = utf8.encode('com.example.notes/v1/note/42');

final key = aes.generateKey(); // 32 random bytes

final payload = await aes.encrypt(
  key: key,
  plainText: utf8.encode('secret'),
  aad: aad,
);

final decrypted = await aes.decrypt(key: key, payload: payload, aad: aad);
print(utf8.decode(decrypted)); // secret
```

### Hardware key (Android and iOS)

`CryptoVaultAesHardwareKey` keeps the key in secure hardware and never gives it to your code. You refer to it by an alias. The key is never given to your code.

- Android: the key is created inside Android Keystore and never leaves it.
- iOS: the Secure Enclave holds P-256 keys only, so it cannot hold an AES key. The plugin makes a P-256 wrapping key in the enclave, wraps a new AES key with it and saves only the wrapped bytes in the Keychain. Each call unwraps the key inside the enclave, uses it and drops it, so the key is plain bytes in memory during that call. The alias names both the wrapping key and the Keychain item, so use one alias for one purpose.

```dart
final keyStore = CryptoVaultAesHardwareKey();
final aad = utf8.encode('com.example.notes/v1/note/42');

await keyStore.generateKey(
  'notes', // keyAlreadyExists if the alias is taken
  options: const CryptoVaultAesKeyOptions(
    ios: CryptoVaultAesIosKeyOptions(
      userAuthentication: CryptoVaultIosUserAuthentication.none,
      dataAccessibility: CryptoVaultIosDataAccessibility.whenUnlockedThisDeviceOnly,
    ),
  ),
);

final payload = await keyStore.encrypt(
  alias: 'notes',
  plainText: utf8.encode('secret'),
  aad: aad,
);

final decrypted = await keyStore.decrypt(
  alias: 'notes',
  payload: payload,
  aad: aad,
);

await keyStore.isKeyExist('notes'); // true
await keyStore.deleteKey('notes');
```

`generateKey` never replaces a key. Call `deleteKey` first; data the old key protected can then never be opened. Keys do not survive an app reinstall or a device restore, so never keep data encrypted this way as the only copy. When the iOS wrapping key is lost, `encrypt` and `decrypt` throw `keyPermanentlyInvalidated`.

Android and iOS have no setting in common, so each has its own options object. Pass both. Each platform reads only its own:

```dart
await keyStore.generateKey(
  'notes',
  options: CryptoVaultAesKeyOptions(
    android: CryptoVaultAesAndroidKeyOptions(
      hardwareLevel: CryptoVaultAndroidHardwareLevel.strongBox,
      userAuthenticationValiditySeconds: 30,
    ),
    ios: const CryptoVaultAesIosKeyOptions(
      userAuthentication: CryptoVaultIosUserAuthentication.userPresence,
      dataAccessibility: CryptoVaultIosDataAccessibility.whenUnlockedThisDeviceOnly,
    ),
  ),
);
```

- `hardwareLevel` is required on Android and the iOS fields are required on iOS. `strongBox` keeps the key in StrongBox, and a device without it throws `algorithmNotSupported` and makes no key. `trustedEnvironment` throws `algorithmNotSupported` until the Android library can enforce it. Android fields you leave out use the defaults of the Android library. `userAuthenticationValiditySeconds` lets the key be used for that many seconds after the user unlocks the device. Android fails with `userNotAuthenticated` and shows no prompt.
- The Swift library has no defaults, so `ios` is required and both of its fields are required.
- iOS always requires the Secure Enclave. There is no software fallback and no option for one. `generateKey` fails with `algorithmNotSupported` on a device without an enclave. Some Simulators have one and some do not, so test on an iPhone.
- `userAuthentication` is checked by the system on every use: `userPresence` asks for Face ID, Touch ID or the passcode. `biometryCurrentSet` stops working when the enrolled biometrics change. Any level other than `none` needs a Secure Enclave.

### Upgrading to 2.0.0

AES changed to the `crypto_vault` 4.0.0 contract, with no compatibility layer:

- GCM only. `CryptoVaultAesMode`, `CryptoVaultEncryptedData`, 128-bit keys and the `keySize` and `mode` options are removed.
- `encrypt` returns one `Uint8List` payload, `nonce | cipher text | tag`. `decrypt` takes it. There is no separate IV and no version byte. If you want a version or a key ID, add your own header.
- `aad` is required, and it may be empty.
- `CryptoVaultAesKeyStore` is renamed `CryptoVaultAesHardwareKey`. `generateKey` on an alias that exists throws `keyAlreadyExists` instead of replacing the key.
- `CryptoVaultAesKeyOptions` has no shared fields any more. `hardwareLevel` (required, replaces `strongBoxBacked`), `unlockedDeviceRequired` and `userAuthenticationValiditySeconds` are on `CryptoVaultAesAndroidKeyOptions`. iOS settings are on `CryptoVaultAesIosKeyOptions` and are all required.
- The iOS hardware key is implemented and needs iOS 16+ and Swift Package Manager (see below).

Ed25519 changed in the same way:

- `CryptoVaultEd25519KeyStore` is renamed `CryptoVaultEd25519HardwareKey`, and it works on iOS. `generateKey` takes `options` instead of `userAuthenticationValiditySeconds` (now `CryptoVaultEd25519AndroidKeyOptions.userAuthenticationValiditySeconds`), and it throws `keyAlreadyExists` instead of replacing a key.
- The hardware key class has no `verify`. Pass the public key to `CryptoVaultEd25519().verify`.
- `CryptoVaultEd25519` refuses data over 16 MiB, and refuses small-order and non-canonical public keys with `invalidKey`.

### Swift Package Manager (iOS)

The iOS code depends on a Swift package, which CocoaPods cannot fetch. Enable Swift Package Manager in the app:

```bash
flutter config --enable-swift-package-manager
```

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

Keys and data are `Uint8List`: a private key is a 32-byte seed, a public key is 32 bytes and a signature is 64 bytes (RFC 8032). Every failure is thrown as a `CryptoVaultException`.

### Software key

```dart
final ed25519 = CryptoVaultEd25519();
final data = utf8.encode('secret');

final keyPair = await ed25519.generateKey();

final signature = await ed25519.sign(
  privateKey: keyPair.privateKeyBytes,
  data: data,
);
final verified = await ed25519.verify(
  publicKey: keyPair.publicKeyBytes,
  data: data,
  signature: signature,
);
```

`verify` returns `true` only for a valid signature. It returns `false`, without saying why, for a signature that is not 64 bytes, does not match, or whose `R` half is a small-order point. It throws `invalidKey` for a public key that is not 32 bytes, is not a canonical point or has small order, and `invalidArgument` for data over 16 MiB. The Android and iOS libraries apply the same rules, and all three pass the same test vectors.

### Hardware key (Android 13+ and iOS)

`CryptoVaultEd25519HardwareKey` keeps the private key out of your code. You refer to it by an alias.

- Android: the key is created in Android Keystore and never leaves it. StrongBox cannot hold Ed25519 keys, and many devices keep the key in software, so Android cannot promise secure hardware for this key.
- iOS: the Secure Enclave holds P-256 keys only. The plugin keeps the Ed25519 seed wrapped by a P-256 key in the enclave, and only the wrapped bytes are in the Keychain. The seed is plain bytes in memory during each `sign` call. A device without a Secure Enclave fails with `algorithmNotSupported`.

```dart
final hardwareKey = CryptoVaultEd25519HardwareKey();

// keyAlreadyExists if the alias is taken. Returns the 32-byte public key.
final publicKey = await hardwareKey.generateKey('signing');

final signature = await hardwareKey.sign(alias: 'signing', data: data);

// This class has no verify. The public key goes to the software class.
final verified = await CryptoVaultEd25519().verify(
  publicKey: publicKey,
  data: data,
  signature: signature,
);

await hardwareKey.getPublicKey('signing');
await hardwareKey.isKeyExist('signing');
await hardwareKey.deleteKey('signing');
```

`generateKey` never replaces a key. Call `deleteKey` first, and register the new public key with whoever verifies your signatures. Keys do not survive an app reinstall or a device restore. When the key is lost, `sign` throws `keyPermanentlyInvalidated`.

Android has its own options. iOS has none that your app can set.

```dart
await hardwareKey.generateKey(
  'signing',
  options: const CryptoVaultEd25519KeyOptions(
    android: CryptoVaultEd25519AndroidKeyOptions(
      unlockedDeviceRequired: true,
      userAuthenticationValiditySeconds: 30,
    ),
  ),
);
```

- A field you leave out uses the default of the Android library. `userAuthenticationValiditySeconds` works as described for AES.
- `sign` accepts at most 16 KiB on Android (`invalidArgument` above that) and 1 MiB on iOS. Sign a hash of bigger data. `CryptoVaultEd25519` accepts up to 16 MiB.
- Before Android 13 every call fails with `algorithmNotSupported`.
- A signature made on iOS may differ byte for byte from one made on Android or in Dart, and every verifier accepts all of them. Never use signature bytes as an ID.

## HPKE

Encrypt to a public key, so only the holder of the private key can read it: [RFC 9180](https://www.rfc-editor.org/rfc/rfc9180.html) in base mode, with HKDF-SHA256 and AES-256-GCM. The native libraries do the work: `CryptoVaultHPKE` on Android and `HPKECipher` with `HPKEKeyPair` on iOS. Any RFC 9180 library with the same suite, the same `info` and an empty `aad` can open the output.

```dart
final hpke = CryptoVaultHpke();
final info = utf8.encode('com.example.chat/v1/message');

// Recipient: make a key pair for this exchange and share only the public key.
final recipient = await hpke.generateKey();

// Sender: needs only the public key.
final payload = await hpke.encrypt(
  recipientPublicKey: recipient.publicKeyBytes,
  plainText: utf8.encode('secret'),
  info: info,
);

// Recipient.
final plain = await hpke.decrypt(
  keyPair: recipient,
  encrypted: payload,
  info: info,
);
await recipient.dispose();
```

- A new ephemeral key is made inside every `encrypt` call.
- `info` is required and may be empty. Both sides must pass the same bytes. There is no `aad`: put the context in `info`, as RFC 9180 section 8.1 allows.
- The private key cannot be read. `CryptoVaultHpkeKeyPair` holds it for one exchange. It lives in memory only, so it cannot be stored, and an app restart ends the exchange. Call `dispose()` when the exchange is over.
- HPKE does not prove who sent a message. Sign it if the recipient must know.

| Suite | Protects against | Runs on | Public key | Added to each message |
|---|---|---|---|---|
| `CryptoVaultHpkeSuite.x25519` (default) | Today's computers | Android, and iOS 17 or later | 32 bytes | 48 bytes |
| `CryptoVaultHpkeSuite.xWing` | Also future quantum computers | Android 17, or 12+ with SDK extension 22 | 1216 bytes | 1136 bytes |

X-Wing combines X25519 with ML-KEM-768 and is still an IETF draft. Check `await hpke.isSupported(suite)` first. The plugin never falls back to `x25519` by itself. On iOS, `isSupported` is `false` for X-Wing and below iOS 17, and the other calls fail with `algorithmNotSupported`.

The two platforms differ in these ways:

- Android refuses a plain text over 16 MiB. iOS has no limit, so a bigger payload made on iOS does not open on Android.
- On iOS a key pair opens one message, and a second `decrypt` fails with `keyNotFound`. Android does not stop a second `decrypt`. Treat every pair as one-time on both.
- A bad recipient public key is `invalidKey` on Android and `unknown` on iOS, because the Swift library reports one error for every sealing failure.

The example app writes the flow out with a challenge, a bound `info` and a payload header: [hpke_contract.dart](example/lib/domain/contract/hpke_contract.dart), [hpke_flow.dart](example/lib/domain/flow/hpke_flow.dart) and [hpke_recipient.dart](example/lib/domain/recipient/hpke_recipient.dart).

### Upgrading to 2.0.0 (HPKE)

- HPKE runs natively on both platforms. The pure Dart X25519 path and its hand-written key schedule are removed, so HPKE needs a device or a simulator and has no web support.
- `generateKey` returns a `CryptoVaultHpkeKeyPair` and not a `CryptoVaultKeyPair`. Its private key is not readable, and the pair cannot be stored.
- `decrypt` takes `keyPair` and not `recipientKeyPair`, and it takes the suite from the pair.
- `info` may be empty.

## Key agreement (X25519 and P-256)

Two parties agree on the same AES key. Each side passes its own private key and the other side's public key. The result is a 32-byte AES-256 key made with HKDF-SHA256. The raw shared secret never leaves the library.

Agreement does not prove who a public key belongs to. Get the peer key from a source you trust, or check a signature on it. The plugin adds nothing to `salt` and `info`. Your app decides both, and both sides must pass the same bytes. A good `info` names the protocol and its version, the purpose of the key, both public keys in a fixed order and the identifiers of both parties. Use one purpose per key, so a key is never used for two jobs. `salt` is required and may be empty, which HKDF treats as 32 zero bytes. `info` may be empty. The example app shows a full layout: [ecdh_contract.dart](example/lib/domain/contract/ecdh_contract.dart).

A derived key is plain bytes in Dart memory, and Dart cannot erase it. The same holds for software private keys.

### X25519, software key

Keys are raw 32-byte values.

```dart
final x25519 = CryptoVaultX25519();

final mine = await x25519.generateKey(); // send mine.publicKeyBytes to the peer
final key = await x25519.deriveAesKey(
  privateKey: mine.privateKeyBytes,
  peerPublicKey: peerPublicKey,
  info: info,
  salt: salt,
);
```

A peer key that is not 32 bytes, and a peer key that gives an all-zero secret, throw `invalidKey`.

### X25519, Android key store key (Android 13+)

The key lives in Android Keystore and never leaves it. StrongBox cannot hold X25519 keys. The Swift library has no X25519 key that stays between launches, so on iOS every call throws `algorithmNotSupported`. Use `CryptoVaultX25519` there.

```dart
final keyStore = CryptoVaultX25519AndroidKeyStore();

// keyAlreadyExists if the alias is taken. Returns the 32-byte public key.
final publicKey = await keyStore.generateKey('session');
final key = await keyStore.deriveAesKey(
  alias: 'session',
  peerPublicKey: peerPublicKey,
  info: info,
  salt: salt,
);

await keyStore.getPublicKey('session');
await keyStore.isKeyExist('session');
await keyStore.deleteKey('session');
```

`generateKey` never replaces a key. Call `deleteKey` first. The options are `unlockedDeviceRequired` and `userAuthenticationValiditySeconds`, and a field you leave out uses the default of the Android library.

### P-256, software key

Public keys are X.509 DER (91 bytes). Private keys are PKCS#8 DER.

```dart
final p256 = CryptoVaultP256();

final mine = await p256.generateKey();
final key = await p256.deriveAesKey(
  privateKey: mine.privateKeyBytes,
  peerPublicKey: peerPublicKey,
  info: info,
  salt: salt,
);
```

The class accepts only the exact 91-byte form. A key with trailing bytes, another curve, a compressed or hybrid point, or a point off the curve throws `invalidKey`.

### P-256, hardware key (Android 12+ and iOS)

`CryptoVaultP256HardwareKey` keeps the private key in secure hardware. You refer to it by an alias. It has no software fallback.

- Android: the app chooses `hardwareLevel` in `CryptoVaultP256AndroidKeyOptions`, and the field is required. `strongBox` asks for StrongBox, and a device without it throws `strongBoxNotSupported`. `trustedEnvironment` throws `algorithmNotSupported` until the Android library can enforce it. Key agreement in StrongBox is not tested on a device yet, so a StrongBox that cannot do it may report `unknown`.
- iOS: the key is in the Secure Enclave. A device without one throws `algorithmNotSupported`.

```dart
final hardwareKey = CryptoVaultP256HardwareKey();

// keyAlreadyExists if the alias is taken. Returns the 91-byte public key.
final publicKey = await hardwareKey.generateKey(
  'session',
  options: const CryptoVaultP256KeyOptions(
    android: CryptoVaultP256AndroidKeyOptions(
      hardwareLevel: CryptoVaultAndroidHardwareLevel.strongBox,
    ),
  ),
);

final key = await hardwareKey.deriveAesKey(
  alias: 'session',
  peerPublicKey: peerPublicKey,
  info: info,
  salt: salt,
);

await hardwareKey.getPublicKey('session');
await hardwareKey.isKeyExist('session');
await hardwareKey.deleteKey('session');
```

`generateKey` never replaces a key. Keys do not survive an app reinstall or a device restore, and then `deriveAesKey` throws `keyPermanentlyInvalidated`. A peer key that is not valid throws `invalidKey`.

Peer key forms differ a little. The Android library accepts only the 91-byte X.509 form. The Swift library also accepts the 65-byte point, and the plugin adds no check. Always send the 91-byte form, so a key that works on iOS works on Android. Inside `info`, put the public keys in one form on both sides. The example app uses the raw 32 bytes for X25519 and the 65-byte point for P-256.

## EC P-256 signing

Public keys are X.509 DER, private keys PKCS#8 DER, signatures DER-encoded ECDSA with SHA-256.

### Software key

```dart
final ec = CryptoVaultEc();
final keyPair = await ec.generateKey();

final signature = await ec.sign(privateKey: keyPair.privateKeyBytes, data: data);
final verified = await ec.verify(
  publicKey: keyPair.publicKeyBytes,
  data: data,
  signature: signature,
);
```

### Key store key (Android)

```dart
final keyStore = CryptoVaultEcKeyStore();

final publicKey = await keyStore.generateKey(
  'identity',
  options: const CryptoVaultEcKeyOptions(strongBoxBacked: false),
);
final signature = await keyStore.sign(alias: 'identity', data: data);
```

## Errors

`CryptoVaultException.code` is a `CryptoVaultErrorCode`:

| Code | Meaning |
|---|---|
| `strongBoxNotSupported` | StrongBox is not available |
| `invalidKeySize` | AES allows 128 or 256, RSA 2048, 3072 or 4096 |
| `invalidKeyAlias` | The alias is blank |
| `invalidKey` | Key bytes have the wrong length or format |
| `invalidArgument` | Another argument is out of range, or the input is malformed |
| `keyPermanentlyInvalidated` | The key is lost, for example the iOS wrapping key is gone. Generate the key again |
| `userNotAuthenticated` | Authenticate the user first |
| `integrityCheckFailed` | Encrypted data was changed, or the key, `aad` or `info` is wrong |
| `keyAlreadyExists` | The alias already holds a key. Delete it first |
| `keyTypeMismatch` | The alias holds another type of key |
| `keyNotFound` | Nothing is stored under the alias |
| `algorithmNotSupported` | The OS version is too old, or the iOS device has no Secure Enclave |
| `unknown` | Anything else; see `message` |

## Public types

| Type | Purpose |
|------|---------|
| `CryptoVaultAes` | AES with a software key |
| `CryptoVaultAesHardwareKey` | AES with a key store key |
| `CryptoVaultKeyManager` | StrongBox support check |
| `CryptoVaultAesKeyOptions` | Key store key options |
| `CryptoVaultEncryptedData` | Ciphertext and IV |
| `CryptoVaultAesMode` | GCM or CBC |
| `CryptoVaultErrorCode` | Failure reason |
| `CryptoVaultRsa` | RSA with a software key |
| `CryptoVaultRsaKeyStore` | RSA with a key store key |
| `CryptoVaultRsaKeyOptions` | Key store key options |
| `CryptoVaultKeyPair` | Public and private key bytes |
| `CryptoVaultEd25519` | Ed25519 with a software key |
| `CryptoVaultEd25519HardwareKey` | Ed25519 with a hardware key |
| `CryptoVaultEd25519KeyOptions` | Hardware key options |
| `CryptoVaultEc` | EC P-256 signing with a software key |
| `CryptoVaultEcKeyStore` | EC P-256 signing with a key store key |
| `CryptoVaultEcKeyOptions` | Key store key options |
| `CryptoVaultX25519` | X25519 key agreement with a software key |
| `CryptoVaultX25519AndroidKeyStore` | X25519 key agreement with an Android key store key |
| `CryptoVaultX25519AndroidKeyOptions` | Android key store key options |
| `CryptoVaultP256` | P-256 key agreement with a software key |
| `CryptoVaultP256HardwareKey` | P-256 key agreement with a hardware key |
| `CryptoVaultP256KeyOptions` | Hardware key options |
| `CryptoVaultP256AndroidKeyOptions` | Android hardware key options |
| `CryptoVaultAndroidHardwareLevel` | `strongBox` or `trustedEnvironment` |
| `CryptoVaultHpke` | Encrypt to a public key |
| `CryptoVaultHpkeSuite` | X25519 or X-Wing |
| `CryptoVaultHpkeKeyPair` | The key pair of the party that decrypts, from `CryptoVaultHpke.generateKey` |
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
- Ed25519 keys, data and signatures are `Uint8List` instead of base64 strings. `generateSignature` / `verifySignature` are now `sign` / `verify`, and `verifySignatureUsingPrivateKey` is removed.
- A 0.x Ed25519 private key is 64 bytes; its first 32 bytes are the new private key. Public keys and signatures are unchanged:

```dart
final privateKey = base64.decode(oldPrivateKey).sublist(0, 32);
```

- `CryptoVaultConfig` and `CryptoVaultSignature` are removed. Every failure is thrown.
- `CryptoVaultEc` was X25519 and is now `CryptoVaultX25519`; `CryptoVaultEc` now means EC P-256. `CryptoKey` is removed. 0.x X25519 keys still work after decoding them:

```dart
final key = await CryptoVaultX25519().deriveAesKey(
  privateKey: base64.decode(oldPrivateKey),
  peerPublicKey: base64.decode(oldPeerPublicKey),
  info: info,
  salt: salt,
);
```

- The package is now a Flutter plugin.

## License

See [LICENSE](LICENSE).
