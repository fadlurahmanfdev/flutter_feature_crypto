# Grand design: crypto_vault (Flutter plugin)

Status: draft for review, 2026-12-21, revised the same day after the maintainer's first review. Phase 1 (AES), Phase 3 (Ed25519), Phase 5 (ECDH) and Phase 6 (HPKE) are implemented, see section 7. Nothing else in this file has been implemented. Section 6 lists the decisions that need the maintainer's answer before the matching phase starts. The four rules the maintainer gave in that review are in section 2 and marked "Decided".

## 1. Goal

`crypto_vault` gives Flutter apps cryptography with one Dart API on Android and iOS. It does not implement any algorithm. Two native libraries do that, and the plugin only connects them to Dart.

| Platform | Native library | Repository | Pinned to (testing) | Pinned to (publish) |
|---|---|---|---|---|
| Android | `crypto_vault` (Kotlin, Tink, Android Keystore) | `fadlurahmanfdev/kotlin_feature_crypto` | branch `refactor/4.0.0`, through `mavenLocal()` | tag, through Maven Central |
| iOS | `CryptoVault` (Swift, CryptoKit, Keychain, Secure Enclave) | `fadlurahmanfdev/swift_feature_crypto` | branch `main` (already set in `ios/crypto_vault/Package.swift`) | tag, `from:` or `exact:` |

Toolchain: Flutter 3.41.6 (Dart 3.11.4, checked with `flutter --version`). Android minSdk 24. iOS 16.

## 2. Who owns what

There are three parties, and the plugin sits in the middle of two relationships. To the native libraries the plugin is the app. To a Flutter app the plugin is the library. The rule from both native `AGENTS.md` files carries through unchanged:

- If the algorithm needs a value to run, the native library owns it.
- If the algorithm does not need it, the Flutter app owns it. Two apps may choose differently.
- The plugin owns neither. It carries values across the Pigeon channel and does not add, default, label, reorder or interpret them.

| Party | Owns | Examples |
|---|---|---|
| Native library | The flow: suite, key checks, nonce, length checks, uniform error, key custody primitives | AES-256-GCM nonce and `nonce \| cipher text \| tag` form, HPKE suite, Keystore key creation |
| Plugin | The bridge: Pigeon messages, type mapping, error mapping, threading, the shared Dart error type | `AesHardwareKeyHostApi`, `CryptoVaultException` |
| Flutter app | The contract: bytes that carry meaning for one protocol | `aad`, HKDF `info` and `salt`, signed bytes, labels, version bytes, key IDs, payload layout, key rotation, replay protection, wire encoding |

### Sorting a new value, in order

1. Could a server that knows only the standard open or verify these bytes with a standard library? If not, it is contract. The plugin must not add it.
2. Does the algorithm need it to be safe or correct (key check, fresh nonce, length check)? Then it is flow, and it is already in a native library. Pass it through.
3. Is it a choice between standard forms (raw or DER signature, which context bytes to bind)? Then it is contract. The native library keeps one fixed form. The plugin does not pick another.
4. Is it a limit of the platform (Keystore signs at most 16 KiB, a minimum API level)? Then it is flow. Document it and surface it as an error.
5. Does it exist in only one native library? Stop. Section 6 tells how to raise it.

### The stop rule

If a needed feature is missing from a native library, or the two libraries behave differently, the plugin does not fill the gap. Not in Kotlin, not in Swift, not in Dart. The agent stops, writes the gap in section 6 of this file, and asks the maintainer. The fix is one of three: change the native library, narrow the Dart API to what both cover, or mark the algorithm unsupported on one platform.

### Decided: software keys run in Dart

If Dart can do an operation with a key that the app holds as bytes, the plugin does it in Dart. No Pigeon call and no native code. Native code is for what Dart cannot do:

- keys that stay under platform protection (Android Keystore, iOS Secure Enclave and Keychain)
- HPKE (no vetted Dart package, D5) and X-Wing
- Android-only features such as the StrongBox support check and certificate chains

Conditions, so that "do it in Dart" does not turn into "write our own algorithm":

1. Use a vetted package, never hand-written primitives. Composing primitives into a protocol by hand (an HPKE key schedule, ECIES, a custom HKDF) counts as writing an algorithm. The packages now in `pubspec.yaml` are `cryptography` 2.9.0 (publisher `dint.dev`) and `pointycastle` 4.0.0 (publisher `bouncycastle.org`), both read from the pub.dev API on 2026-12-21. The maintainer approves each package before it is relied on.
2. Dart output equals native output. The same forms (AES `nonce | cipher text | tag`, raw 64-byte ECDSA signature, SPKI DER public key) and the same known-answer vectors pass in Dart and in both native libraries.
3. A package default never decides a parameter. The OAEP hash, the MGF1 hash, the PSS salt length, the ECDSA signature form and the HKDF inputs are set explicitly and tested. Each "check" in the table below comes from a TODO in the `cryptography` skill and needs a test before use.

| Scheme (software key) | Dart package | Check before use |
|---|---|---|
| AES-256-GCM | `cryptography` (`AesGcm`) | 256-bit key, 12-byte nonce made by the package, 16-byte tag, `aad` passed through |
| RSA-OAEP key transport, RSA-PSS | `pointycastle` | OAEP hash, MGF1 hash and PSS salt length can be set to the agreed values; public key size and exponent are checked |
| Ed25519 | `cryptography` (`Ed25519`) | Strict verification (scalar below the group order, small-order points). Checked on 2026-12-21 with `test/vectors/ed25519-v1.json`: the package refuses a scalar not below the group order and points that are not on the curve, but accepts a forged signature for a small-order key, so `lib/src/internal/crypto_vault_ed25519_profile.dart` adds the small-order and canonical-encoding checks of the native libraries |
| ECDSA P-256 | `cryptography` (`Ecdsa.p256`) or `pointycastle` | Signature is raw `r \| s` of 64 bytes, public key is SPKI DER, a public key is validated |
| X25519, HKDF | `cryptography` (`X25519`, `Hkdf`). Approved and in use since Phase 5 | Key encodings, shared-secret length, an all-zero secret refused, `salt` and `info` passed as given |
| P-256 ECDH | `pointycastle` (`ECDHBasicAgreement`) with the strict X.509 codec, and `cryptography` `Hkdf`. In use since Phase 5 | The shared vectors pass: the codec refuses trailing bytes, another curve, hybrid and compressed points and points off the curve |
| HPKE | none approved | Native on both platforms (D5). The package `hpke` 0.1.0 has no verified publisher and is not approved |
| ECIES | not applicable | Removed in Phase 5. It is a protocol that neither native library has. An app can build it from ECDH, HKDF and AES-GCM, and that belongs in the example app |

Dart cannot erase `Uint8List` copies. The doc comment of every software-key API says so, and says to use the hardware key class (below) when the key must not be exportable.

### Decided: the example app owns the contract, the flow and the order

The plugin owns the functions. The Flutter app owns what the bytes mean and the order of the steps. The example app is where a reader sees the best practice, so it has to follow the same split the Kotlin and Swift sample apps use.

```text
example/lib/
├── domain/
│   ├── contract/    one file per scheme: labels, versions, key IDs, `aad`, `info` and `salt` builders,
│   │                payload header, length-prefixed fields, size limits
│   ├── flow/        the order of steps: generate, wrap, store, load, unwrap, rotate, delete
│   ├── recipient/   stand-ins for the other party: challenge store, key registry
│   └── runner/      runs each scheme twice and returns both results
└── presentation/    screens and the result sheet
```

- Every scheme screen shows two results. "Flow:" is the raw plugin call. "Best practice:" is the same call wrapped in the example contract.
- A contract value (label, version byte, key ID, `aad` layout, account name, rotation rule) lives in `example/lib/domain/contract` and nowhere in `lib/`.
- Another app may choose different values, and the example says so in a comment at each one.
- The current example (`data`, `examples`, `presentation`) does not have this split. It moves in Phase 0.

### Decided: platform config

Android and iOS need different variables. The rules for where one goes:

1. Needed by both platforms with the same meaning: a standard named parameter of the function.
2. Needed by Android only: a field of `CryptoVault<Scheme>AndroidKeyOptions`.
3. Needed by iOS only: a field of `CryptoVault<Scheme>IosKeyOptions`.
4. Needed by both with a different meaning or type: one field in each options class. One shared field that a platform ignores or reads differently is not allowed.
5. The plugin sets no default of its own. When the native library has a default, the Dart field is nullable and the adapter leaves the library to use its default. When the library has none, the field is required, and the platform that needs it throws `invalidArgument` if it is missing.
6. Both options objects are always accepted. The adapter reads its own platform's object and ignores the other one.
7. A function that exists on one platform only lives in a class named for that platform (for example `CryptoVaultAndroidKeyManager`), and the other platform throws `algorithmNotSupported`.

How the variables sort today (read from both libraries):

| Variable | Android (Kotlin) | iOS (Swift) | Goes in |
|---|---|---|---|
| Key name | `keyStoreAlias` | `service` (one service holds one key) | standard `alias`, passed unchanged to either name |
| `aad`, `info`, `salt`, message, public key | bytes | bytes | standard parameters |
| StrongBox | `KeyProtection.strongBoxBacked`. Throws `STRONG_BOX_NOT_SUPPORTED` when the device has none, with no software fallback | none | Android options for key-kept-by-platform classes. `HardwareKey` classes use `hardwareLevel` instead (next row) |
| Hardware level (`HardwareKey` only) | `strongBox` or `trustedEnvironment`, chosen by the app | none, the Secure Enclave is the only level | Android options, required (neither library has a default for it) |
| Unlocked device only | `KeyProtection.unlockedDeviceRequired` | none | Android options |
| Attestation challenge | `attestationChallenge` | none | Android options |
| User authentication | `userAuthenticationValiditySeconds`: a window after unlock | `UserAuthentication`: `none`, `userPresence`, `biometryCurrentSet`, enforced on every use | one field in each options class (rule 4) |
| Refuse a software key | no switch in Kotlin. `HardwareKey` classes get it through `hardwareLevel` and D12 | `requireHardware` | `HardwareKey` classes: iOS `true`, fixed and not exposed. Key-kept-by-platform classes: iOS options, nullable where Swift has a default (Ed25519), required where it has none |
| Largest message to sign | fixed by the library | `maximumMessageByteCount`: default 1 MiB for Ed25519, none for ECDSA and RSA | iOS options, required for ECDSA and RSA |
| ECDSA twin policy | none | `ECDSATwinPolicy` | iOS options, required (no library default) |
| RSA modulus | `keySize` 3072, `fallbackKeySize` 2048 | `RSAModulusPolicy`: `require3072`, `allow2048Fallback` | Phase 2 decides. Candidate: standard `allow2048Fallback`, which both can honour |
| Signature and public key forms | fixed raw and SPKI | `ECDSAFormat`, `RSAPublicKeyEncoding` | not exposed. The plugin passes the one form Kotlin fixes (D4) |
| HPKE suite | `HPKESuite` | X25519 only | standard `suite`. iOS reports X-Wing as unsupported |
| Protection level in a result | `KeyProtectionLevel` | `KeyProtection` | returned model, one Dart enum (D11) |

### Decided: names that fit both platforms

Do not use `KeyStore`, `Keychain`, `SecureEnclave` or `StrongBox` in a name that both platforms serve, when the class means the same thing on both. Those are one platform's words. A name with a platform word is for a function that exists on that platform only. The one open exception is the AES, RSA and Ed25519 key classes, see D13.

### Decided: two classes for each scheme, and what `HardwareKey` means

Each scheme has a software class. A scheme whose key can be kept by the platform has a second class, in one of two kinds. The app picks by where the key lives.

| Kind | Meaning | If the hardware is missing |
|---|---|---|
| Software class, `CryptoVault<Scheme>` | The key is bytes in the app. Runs in Dart. | Always works |
| `HardwareKey`, `CryptoVault<Scheme>HardwareKey` | The platform protects the private key with secure hardware. Either the key is created in the hardware and every operation runs inside it (ECDSA P-256, P-256 agreement), or a key in the hardware wraps it (AES, Ed25519). The key is never plain bytes in the app. For the first kind on Android the app chooses the level (below). | Throws `algorithmNotSupported`. There is no software fallback and no option to allow one. |
| Key kept by the platform, `CryptoVault<Scheme>KeyStore` (kept name, D13) | The platform protects the key at rest. On Android the Keystore holds it. On iOS the Secure Enclave cannot hold this key type, so it is stored wrapped by an enclave key and is plain bytes in memory during each call. | Works with a software wrapping key, and reports the protection level (D11). iOS `requireHardware` is an iOS option. |

`HardwareKey` is for a scheme whose key the platform can protect with secure hardware. The Secure Enclave holds P-256 keys only, so on iOS the key of ECDSA P-256 and P-256 agreement lives in the enclave, and the AES key and the Ed25519 seed are wrapped by an enclave P-256 key. Decided on 2026-12-21: AES and Ed25519 are `HardwareKey` classes, and iOS passes `requireHardware: true` as a fixed value. RSA is not decided yet (D13). Android cannot promise hardware for AES and Ed25519 keys until Kotlin enforces it (D12), and the doc comments say so. A class that cannot keep its promise on one platform throws there, it does not weaken the promise.

| Scheme | Software class (Dart, bytes) | Second class (native, alias) | Kind |
|---|---|---|---|
| AES-256-GCM | `CryptoVaultAes` | `CryptoVaultAesHardwareKey` | key kept by the platform, see D3 |
| RSA-OAEP, RSA-PSS | `CryptoVaultRsa` | `CryptoVaultRsaKeyStore` | key kept by the platform |
| Ed25519 | `CryptoVaultEd25519` | `CryptoVaultEd25519HardwareKey` (Android API 33), no `verify`, the software class verifies | `HardwareKey`, key wrapped on iOS |
| ECDSA P-256 | `CryptoVaultEcdsa` | `CryptoVaultEcdsaHardwareKey` | `HardwareKey` |
| P-256 agreement | `CryptoVaultP256` | `CryptoVaultP256HardwareKey` (Android API 31) | `HardwareKey` |
| X25519 agreement | `CryptoVaultX25519` | `CryptoVaultX25519AndroidKeyStore`, Android only (API 33, D6) | key kept by the platform. StrongBox cannot hold X25519. Once D12 is done it could be an Android-only `HardwareKey`, your call |
| HPKE | `CryptoVaultHpke` (native, an opaque key pair, D5 and D22) | none | none |

Rules for the pair:

- The software class takes and returns bytes. It holds no state and no alias. It also holds every operation that needs only a public key (verify, RSA wrap, HPKE seal), so the second class does not copy them. To verify a signature from a protected key, pass its public key bytes to the software class.
- The second class takes an alias. The private key never enters Dart (a key kept by the platform on iOS is plain only inside the native call). It has `generateKey`, `getPublicKey`, the operations that need the private key, `isKeyExist`, `deleteKey` and a key info call that returns the protection level.
- Both classes use the same operation names and the same byte forms, so an app can move from one to the other by changing where the key comes from.
- The second class is the default. The README, the example app and the doc comments lead with it, and send a reader to the software class only when the key must be exportable. This follows the `cryptography` skill, which prefers the platform's protected key and accepts Dart only for exportable keys.
- A `HardwareKey` class passes `requireHardware: true` to Swift as a fixed value. On Android the app chooses a level in `CryptoVault<Scheme>AndroidKeyOptions.hardwareLevel`, and the field is required:
  - `strongBox`: only StrongBox. The adapter passes `strongBoxBacked: true` and Kotlin throws when StrongBox is missing.
  - `trustedEnvironment`: any secure hardware, so the TEE or StrongBox, never software. Kotlin cannot enforce this yet (D12).
  - The plugin adds no check of its own. A failure from either library becomes `algorithmNotSupported` (hardware or purpose missing) or the matching error code.
- When one platform cannot offer the second class, it throws `algorithmNotSupported`. The software class still works there, because it runs in Dart.
- The `*KeyStore` names are not renamed in this change, and `CryptoVaultEc` splits into `CryptoVaultEcdsa` and `CryptoVaultP256`, the same split Kotlin makes (one key serves one purpose). Renames go into the CHANGELOG migration note.
- Pigeon host API names follow the class names (`EcdsaHardwareKeyHostApi`, `AesHardwareKeyHostApi`). They are internal, so a rename is not a breaking change.
- File layout per scheme: `crypto_vault_<scheme>.dart`, the second class in its own file, the default implementations next to them, and the options classes named `CryptoVault<Scheme>KeyOptions`, `CryptoVault<Scheme>AndroidKeyOptions` and `CryptoVault<Scheme>IosKeyOptions` as AES already has them.

### Decided: generating an AES hardware key

`CryptoVaultAesHardwareKey.generateKey(alias, options)` follows these steps. A key pair does the same and also returns the public key. Only AES is implemented.

Android:

1. Dart sends the alias and the Android options to Kotlin.
2. Kotlin checks the alias. If it exists, it throws `KEY_ALREADY_EXISTS` and the plugin reports `keyAlreadyExists`.
3. Kotlin generates the key in StrongBox (`hardwareLevel: strongBox`, sent as `strongBoxBacked: true`). A device without StrongBox throws and no key is made. `trustedEnvironment` (the TEE, the secure area inside the main chip) throws `algorithmNotSupported` until Kotlin can refuse a software key (D12).
4. Success returns nothing.

iOS:

1. Dart sends the alias and the iOS options to Swift.
2. The adapter makes a software AES key with `CryptoVaultAES.generateKey()`.
3. The adapter calls `CryptoVaultSecureEnclaveKeyStore.save` with the alias as both `service` and `account`. Swift throws `keyAlreadyExists` if the account holds bytes. Otherwise it creates the P-256 key in the Secure Enclave, encrypts the AES key with it and saves the encrypted bytes in the Keychain. `requireHardware` is fixed to `true`, so a device without a Secure Enclave throws `hardwareUnavailable`, which becomes `algorithmNotSupported`.
4. Success returns nothing.

The plugin makes the AES key and calls `save`, because the Swift library does not allow one function that makes a secret, encrypts it and saves it (D3).

## 3. What the native libraries cover

Read from `refactor/4.0.0` (Kotlin) and `main` (Swift), 2026-12-21. Kotlin 4.0.0 is not on Maven Central yet (the latest there is 3.1.0). The Swift repository has no tags.

| Scheme | Kotlin | Swift | Both? |
|---|---|---|---|
| AES-256-GCM, software key | `CryptoVaultAES`: key bytes, `aad`, returns `nonce \| ct \| tag` | `AESGCMCipher`: `SymmetricKey`, `aad`, returns `nonce \| ct \| tag` | Yes |
| AES-256-GCM, key held by the platform | `CryptoVaultAESAndroidKeyStore`: one class, alias, StrongBox, user authentication | No single type. `WrappingKey` + `KeychainManager` + `AESGCMCipher`. The plugin chains them in one adapter file (D3) | Yes, through one plugin adapter on iOS |
| RSA-OAEP key transport | `CryptoVaultRSAOAEP` (software bytes), `...AndroidKeyStore` (alias). `wrapKey(bytes)` | `RSAKeyWrapper.wrap(SymmetricKey, publicKey, encoding)`. Unwrap only through `RSAUnwrappingKey` (vault) | Partly |
| RSA-PSS signature | `CryptoVaultRSAPSS`, `...AndroidKeyStore` | `RSASigner` (vault), `RSAVerifier` (static). Needs `maximumMessageByteCount` | Partly |
| RSA PKCS#1 v1.5 | No | No | Neither |
| Ed25519 | `CryptoVaultED25519` (bytes), `...AndroidKeyStore` (API 33) | `Ed25519Signer` (vault, wrapped seed, one key per service), `Ed25519Verifier` | Yes. Verify with an alias exists only in Kotlin, so the alias class has no `verify` |
| ECDSA P-256 | `CryptoVaultECDSA`, `...AndroidKeyStore`. Fixed: raw `r \| s` 64 bytes, SPKI DER public key | `ECDSASigner` (vault, Secure Enclave), `ECDSAVerifier`. Encoding, twin policy and size limit set by the app, no defaults | Partly |
| X25519 agreement | `CryptoVaultX25519` (bytes), `...AndroidKeyStore` (API 33). `deriveAESKey` returns bytes | `X25519KeyPair.agree(with:)` then `deriveKey(salt:info:)`. No Keychain type | Software only |
| P-256 agreement | `CryptoVaultP256` (bytes), `...AndroidKeyStore` (API 31) | `P256KeyPair` (software), `P256AgreementKey` (Secure Enclave). Since `ad65326` the public key form is the app's choice (`P256PublicKeyEncoding`, no default) | Yes. The plugin fixes X.509 (D20) |
| HPKE | `CryptoVaultHPKE`: X25519 and X-Wing, key bytes, no `aad` input | `HPKECipher.seal` (has `aad`), `HPKEKeyPair.open` (the private key stays inside, opens once). X25519 only, iOS 17 | Yes, with an opaque key pair (D5, D22, D23) |
| ECIES, own HKDF helper | No | No | Neither. Both removed from the plugin in Phase 5, except the HKDF helpers that HPKE still uses |
| Certificate chain, StrongBox check | `CryptoVaultCertificateManager`, `CryptoVaultKeyStoreManager` | No | Android only |

## 4. What the plugin has today, against that rule

| Finding | Where | Why it matters |
|---|---|---|
| iOS AES wrapped the key with raw `SecKey` ECIES code inside the plugin. Fixed in Phase 1 | `ios/crypto_vault/Sources/crypto_vault/AesHardwareKeyHostApiImpl.swift` | That was an algorithm flow written in plugin native code. The file now calls `WrappingKey`, `KeychainManager` and `AESGCMCipher` and no Security function (D3) |
| iOS AES and the Dart `CryptoVaultAes` added a version byte, Android did not. Fixed in Phase 1 | `Data([Self.version]) + combined` in Swift, `_version` in `crypto_vault_aes_default.dart` | A payload made on iOS or in Dart could not be opened on Android. The version byte is contract. Both native libraries and the plugin now use `nonce \| cipher text \| tag` (D2) |
| RSA, EC, Ed25519 and X25519 software keys run in Dart. Ed25519 passes the shared vectors since Phase 3 | `lib/src/{rsa,ec,x25519}/*_default.dart` and `lib/src/internal/crypto_vault_ed25519_default.dart` | Allowed by the "Dart first" rule, if the packages are approved and the checks in section 2 pass |
| Dart HPKE built the RFC 9180 key schedule by hand. Fixed in Phase 6 | `lib/src/hpke/` is deleted | The protocol is now run by the native libraries on both platforms (D5) |
| Dart had its own HKDF helper and ECIES. Fixed in Phase 5 and Phase 6 | `lib/src/common/crypto_vault_hkdf.dart` is deleted | X25519 and P-256 use the package `Hkdf`, ECIES is removed, and the HPKE key schedule that used `hkdfExtract` and `hkdfExpand` is gone |
| Dart RSA offers PKCS#1 v1.5 and free-length OAEP encrypt | `RsaEncryptionPaddingMessage.pkcs1`, `RsaSignaturePaddingMessage.pkcs1` in the Pigeon file | Neither native library has them |
| Android uses `mavenLocal()` for `crypto_vault:4.0.0` | `android/build.gradle.kts` | Works only on a machine that published the library locally. Marked "Proof of test" in the file |
| Android key stores other than AES throw `UNIMPLEMENTED` | `android/.../UnimplementedHostApis.kt` | Expected during the refactor |
| `pubspec.yaml` says Flutter `>=3.22.0`, SDK `>=3.3.0` | `pubspec.yaml` | CI and the maintainer use 3.41.6 |
| The Dart tree does not follow the `flutter-plugin` layout (`api`, `model`, `exception`, `config`, `internal`) | `lib/src` | See D8 |
| The iOS podspec has no dependency on `CryptoVault` | `ios/crypto_vault.podspec` | iOS works through Swift Package Manager only. This is already stated in the 2.0.0 CHANGELOG |

## 5. Architecture

### Layers

```text
Flutter app            contract: aad, info, salt, signed bytes, labels, versions, key IDs
   |
Dart public API        lib/crypto_vault.dart (barrel). Plain types: Uint8List, String, bool, enums, small immutable classes
   |
Dart internal          maps public config to Pigeon messages and back, maps PlatformException to CryptoVaultException.
                       Software keys run here through a vetted package, with no Pigeon call
   |  Pigeon (typed)   pigeons/crypto_vault_api.dart is the single source of the channel contract
Native adapter         Kotlin HostApi impl, Swift HostApi impl: thin, one native-library call per method
   |
Native library         crypto_vault (Kotlin), CryptoVault (Swift): all algorithm code
```

### Decided: Pigeon for every call from Dart to native

Pigeon generates the Dart, Kotlin and Swift sides of the channel from one Dart file. A change to a method or a message is then a compile error on all three sides, not a runtime cast error or a `MissingPluginException`.

1. `pigeons/crypto_vault_api.dart` is the only description of the channel. No hand-written `MethodChannel`, `EventChannel` or map-based message.
2. Only `@HostApi` (Dart calls native). No `@FlutterApi`: native never calls Dart.
3. One host API per class that has a native side (`AesHardwareKeyHostApi`, `EcdsaHardwareKeyHostApi`, the HPKE host API, the Android key manager). A software class has no host API, because it runs in Dart.
4. Every method that does crypto has `@TaskQueue(type: TaskQueueType.serialBackgroundThread)`. Nothing runs on the main thread.
5. Messages use plain types: `Uint8List`, `String`, `bool`, `int`, enums and small classes with named fields. No `Map`, no untyped `Object`. A field is nullable only where the native library has an optional value.
6. Platform options are two messages per scheme, one Android and one iOS (`AndroidAesKeyOptionsMessage` and `IosAesKeyOptionsMessage` exist already). Dart always sends both and each adapter reads its own.
7. Generated files are never edited by hand and are committed: Dart (`lib/src/platform/messages.g.dart`, which moves under `internal` in D8), Kotlin (`Messages.g.kt`, error class `CryptoVaultFlutterError`) and Swift (`Messages.g.swift`, error class `CryptoVaultPigeonError`).
8. The `pigeon` version is pinned exactly (27.3.0 in `pubspec.yaml`), because the generated code changes between versions. An upgrade is its own commit: regenerate, then run all tests.
9. CI regenerates the files and runs `git diff --exit-code`. A change to the Pigeon file without regenerated output fails the build.
10. Pigeon messages are internal models. A public Dart type never exposes one. Public config maps to a message on the way in, and a message maps to a public model on the way out, so a message can change without a public API change.
11. Errors: an adapter throws the generated error class with a `code` that matches a `CryptoVaultErrorCode` name. `platformCall` turns the `PlatformException` into `CryptoVaultException`. This is the only place that does it.

Pigeon has no inheritance or generics, so each scheme gets its own messages. Byte arrays are copied across the channel, so a call with a 16 MiB payload copies it twice, which is a cost to document and not a reason to bypass Pigeon.

### Adapter rules (native code inside this plugin)

An adapter method may:

- convert Pigeon types to the library's types, and back
- call one library function (or the library's own building blocks in the order its documentation gives)
- map a library error to a plugin error code
- choose the thread, through `@TaskQueue` in Pigeon

An adapter method must not:

- call `Cipher`, `Signature`, `KeyAgreement`, `MessageDigest`, Tink, CryptoKit or `SecKey*` crypto functions directly
- concatenate, prefix, split or re-encode bytes (no version byte, no header, no DER conversion)
- hold a default for a contract value
- retry, cache keys, or keep state between calls beyond what the library gives
- catch an error and return `null`, `false` or an empty value

The one place where an adapter chains library blocks is iOS AES key custody, in `AesHardwareKeyHostApiImpl.swift` (D3, decided). The Swift library says that chain is the caller's flow, and the plugin is the caller. The adapter uses library types only, saves the wrapped bytes with no version or header, and takes every setting the library has no default for (`userAuthentication`, `dataAccessibility`) from the app and passes `requireHardware: true` as a fixed value. The second chain is not a chain of library calls but a registry: `HpkeHostApiImpl.swift` keeps the live `HPKEKeyPair` objects by id between `generateKey` and `decrypt` (D22), because the Swift library gives no stored form for the private key. No other adapter keeps state.

### Dart rules

- Every public method has `///` documentation with two parts: "What the library does" (flow) and "What your app decides" (contract). The same split the native libraries use.
- Every call takes only what the operation needs. The API names operations (`encrypt`, `decrypt`, `sign`, `verify`, `deriveAesKey`), never roles (sender, recipient, ephemeral).
- A key is bytes (software) or an alias (hardware key, D10). Dart never learns if a key is short-lived.
- One error type, `CryptoVaultException` with `CryptoVaultErrorCode`. Both native libraries throw one error for every failure on untrusted input, so Dart does not try to tell causes apart.
- Plugin errors are the union of both libraries, mapped once:

| Dart code | Kotlin | Swift |
|---|---|---|
| `invalidKey` | `INVALID_KEY`, `INVALID_KEY_SIZE`, `KEY_TYPE_MISMATCH` | `invalidKey` |
| `invalidArgument` | `INVALID_ARGUMENT`, `INVALID_KEY_ALIAS` | `invalidConfiguration` |
| `integrityCheckFailed` | `INTEGRITY_CHECK_FAILED` | `decryptionFailed`, `verificationFailed` |
| `keyAlreadyExists` | `KEY_ALREADY_EXISTS` | `keyAlreadyExists` |
| `keyNotFound` | `KEY_NOT_FOUND` | `keyUnavailable` (see note) |
| `keyPermanentlyInvalidated` | `KEY_PERMANENTLY_INVALIDATED` | none |
| `userNotAuthenticated` | `USER_NOT_AUTHENTICATED` | `userAuthenticationFailed`, `keyLocked` |
| `algorithmNotSupported` | `ALGORITHM_NOT_SUPPORTED`, `STRONG_BOX_NOT_SUPPORTED` | `hardwareUnavailable` |
| `unknown` | `UNKNOWN` | `signingFailed`, `wrappingFailed`, `encryptionFailed`, `keyAgreementFailed`, `storageFailed` |

The existing `crypto_vault_error_code.dart` is the starting point. Swift `keyUnavailable` means "the key is lost", close to Kotlin `KEY_NOT_FOUND` and `KEY_PERMANENTLY_INVALIDATED`. The mapping is a decision for the phase that touches it, and it needs a test per row.

### Pinning native libraries

Testing now:

- iOS: `branch: "main"` in `ios/crypto_vault/Package.swift`. Keep. SwiftPM allows a branch dependency for a local plugin package, and Flutter links plugins as local packages.
- Android: `mavenLocal()` and `crypto_vault:4.0.0`. The maintainer publishes `refactor/4.0.0` with `./gradlew :crypto_vault:publishToMavenLocal` in the Kotlin repository. This works for the example app on this machine only.
- JitPack would give a branch dependency to other machines, but its API shows the earlier Kotlin tags (`v3.0.0`, `v3.1.0`) as `Error`. Do not rely on it without a test build.

At publish time (release gate, in this order):

1. Kotlin `v4.0.0` is tagged and on Maven Central. Check `https://repo1.maven.org/maven2/com/fadlurahmanfdev/crypto_vault/4.0.0/` returns 200.
2. Swift repository gets its first tag. `Package.swift` changes to `from: "<tag>"` (or `exact:`). A published plugin must not depend on a branch.
3. Remove `mavenLocal()` and its "Proof of test" comment from `android/build.gradle.kts`.
4. `pubspec.yaml`, `android/build.gradle.kts`, `ios/crypto_vault.podspec` and the CHANGELOG carry the same plugin version.
5. `flutter pub publish --dry-run` passes. The example app builds on Android and iOS with the tags.

## 6. Decisions that need the maintainer

Each one blocks the phase named in the last column. The recommendation is mine and has not been agreed, except where the row says "Decided".

| ID | Question | Recommendation | Blocks |
|---|---|---|---|
| D1 | Decided: software keys run in Dart (section 2). Decided for AES on 2026-12-21: `cryptography` 2.9.0 (`AesGcm`) is approved, and the NIST vectors pass in Dart. Decided for ECDH with the Phase 5 plan on 2026-12-21: `cryptography` is approved for X25519 and HKDF, `pointycastle` stays for P-256, ECIES is removed, and the hand-written HKDF is gone for X25519 and EC. Still open for the other schemes: approve `cryptography` and `pointycastle` as the vetted packages, and approve removing the hand-written HKDF, the hand-written HPKE key schedule and ECIES from `lib/`. | Keep both packages in `pubspec.yaml`. Add a test per "check" row in section 2 before a scheme goes live. | Phases 1 to 5 |
| D2 | Decided on 2026-12-21: the version byte is removed from iOS and from Dart. AES payload. iOS and Dart added a version byte, Android did not. | Remove the byte from iOS. Payload on both is the library form `nonce \| cipher text \| tag`. An app that wants a version wraps the payload itself. This breaks iOS payloads from the current unreleased 2.0.0 build, which is acceptable only if no release shipped. | Phase 1 |
| D3 | Decided on 2026-12-21 by the maintainer: option (a), limited to one file. `AesHardwareKeyHostApiImpl.swift` chains `AESGCMCipher.generateKey`, `WrappingKey` (a Secure Enclave P-256 key) and `KeychainManager`, with library types only. The Swift library's own `AGENTS.md` still forbids such a chain inside the Swift library, which is why the chain lives in the plugin. iOS options are required: `userAuthentication`, `dataAccessibility`. `requireHardware` is fixed to true by `CryptoVaultAesHardwareKey`, and `CryptoVaultAes` never calls iOS. Original question: AES key custody. The Secure Enclave holds P-256 keys only, so an AES key cannot live in it, and the AES class is not a `HardwareKey` (your instruction). Kotlin gives one function (`CryptoVaultAESAndroidKeyStore`: generate, encrypt, decrypt by alias). Swift gives parts (`WrappingKey`, `KeychainManager`, `AESGCMCipher`) and says the order is the app's. Options: (a) the plugin chains the parts in the iOS adapter; (b) the plugin exposes a hardware wrapping key (it is P-256, so it is a real `HardwareKey`) and the example app chains the steps, so `CryptoVaultAesHardwareKey` exists on Android only; (c) the Swift library adds an AES custody type like Kotlin's, so `CryptoVaultAesHardwareKey` works on both. | (c). It keeps the AES pair the same on both platforms with a thin adapter. The Swift library already seems to chain generate, wrap and save for Ed25519 (`Ed25519Signer`, `KeychainSeedVault`), so there is precedent, but its `AGENTS.md` forbids that chain for AES: confirm which rule wins. Until (c) exists, iOS `CryptoVaultAesHardwareKey` throws `algorithmNotSupported` and the old raw `SecKey` code is deleted. (b) is the fallback and gives `CryptoVaultWrappingKey` as a `HardwareKey` class. In both, the iOS `service` is the alias, unchanged. | Phase 1 |
| D4 | ECDSA forms. Kotlin fixes raw 64-byte signatures and SPKI DER public keys. Swift requires the app to pick them, plus a twin policy and `maximumMessageByteCount`. | Signature and public key forms are fixed to raw plus SPKI on both, because the same bytes must work on both platforms. They are not exposed. `twinPolicy` and `maximumMessageByteCount` are iOS-only, so they go in the iOS options and are required (the library has no default for ECDSA). Apps that need DER convert in the example contract. | Phase 4 |
| D5 | Decided on 2026-12-21 with the HPKE plan. Both suites run in the native libraries, through one `HpkeHostApi`. Dart takes `info` only, and the iOS adapter leaves `aad` at its empty default. The key pair is opaque in Dart on both platforms (the Swift model): Android keeps the Kotlin private key bytes inside the Dart key pair object, and iOS keeps a handle (D22). The pub.dev package `hpke` 0.1.0 was published on 2026-12-21, has no verified publisher and no likes, so it is not approved. `cryptography` 2.9.0 has no HPKE. The pure Dart X25519 path, the hand-built key schedule and the hand-written HKDF are deleted. `info` may be empty. Original question: HPKE differences. Swift `seal` has `aad`, Kotlin has none. Swift needs iOS 17 and only has X25519. Kotlin has X-Wing (Android 17, or Android 12+ with SDK extension 22). Kotlin returns private key bytes, Swift hides them inside `HPKEKeyPair`. | Dart takes `info` only and iOS passes empty `aad`, so payloads open on both. Report support per suite through `isSupported(suite)`, `false` for X-Wing on iOS and for everything below iOS 17. Dart `generateKey` returns a key pair object, not raw private bytes, if iOS cannot return them. This last point needs a design pass before Phase 6. Dart first does not apply yet: the current Dart key schedule is hand-built, and a pub.dev search for "hpke" returns packages that mention it inside larger or post-quantum libraries, none of which I have vetted. Nominate one and I will check it, or HPKE stays native. | Phase 6 |
| D6 | Decided on 2026-12-21 with the Phase 5 plan: X25519 by alias is Android only. Swift has an in-memory `X25519KeyPair` (one agreement per pair, the private key cannot be supplied) and no type that keeps a key between launches. The class is `CryptoVaultX25519AndroidKeyStore`, named for the one platform. The maintainer did not choose another name. | `algorithmNotSupported` on iOS for every method, with no library call. Ask for an X25519 vault in the Swift library if iOS needs it, built like `Ed25519Signer`. The class would then get a neutral name. | Phase 5 |
| D7 | RSA scope. Native libraries have OAEP key transport and PSS only. Dart has free-length encrypt and PKCS#1 v1.5. Swift RSA wrap takes a `SymmetricKey`, Kotlin takes bytes. Swift's modulus policy and Kotlin's key size differ. | Dart API becomes `wrapKey`, `unwrapKey`, `sign`, `verify`, with a 32-byte AES key as the wrapped value. Remove PKCS#1 v1.5. Done on 2026-12-23 for software keys: `CryptoVaultRsaOaep` and `CryptoVaultRsaPss` replace `CryptoVaultRsa`, and keep `encrypt` and `decrypt`. `wrapKey`, `unwrapKey` and the key store are still open. Modulus: Kotlin takes `keySize` and `fallbackKeySize`, Swift takes `require3072` or `allow2048Fallback`. Phase 2 starts with a standard `allow2048Fallback` bool, which both honour. | Phase 2 |
| D8 | Dart layout. Today `lib/src/<scheme>/` mixes public and internal types. The `flutter-plugin` skill asks for `api`, `model`, `exception`, `config`, `internal`, and generated code under `internal`. | Do it in its own phase (Phase 0), before the scheme work, so later diffs stay small. AES (Phase 1) and Ed25519 (Phase 3) were moved to `api`, `config` and `internal`, with tests in `test/internal`, so Phase 0 moves the other schemes. | Phase 0 |
| D9 | `pubspec.yaml` constraints. | `sdk: ">=3.11.0 <4.0.0"` and `flutter: ">=3.41.6"`, because CI tests only 3.41.6. Say if you want a lower floor. | Phase 0 |
| D10 | Decided by the maintainer: `HardwareKey` means the key lives in secure hardware, and the class throws if hardware is not available. It is used for ECDSA P-256 and P-256 agreement, where the key lives in hardware, and from 2026-12-21 for AES and Ed25519, where a hardware key wraps the key. | Keep, with the meaning in section 2. Today that is `CryptoVaultAesHardwareKey`, `CryptoVaultEd25519HardwareKey`, `CryptoVaultEcdsaHardwareKey` and `CryptoVaultP256HardwareKey`. Consequences: these classes do not work on the iOS Simulator (no Secure Enclave) or on a device without hardware, and their integration tests need a real device. | Phase 0 |
| D11 | The protection level in a result. Kotlin has `SOFTWARE`, `SECURE_HARDWARE`, `TRUSTED_ENVIRONMENT`, `STRONG_BOX`, `UNKNOWN`. Swift has `software`, `hardwareWrapped` (an Ed25519 or RSA key wrapped by an enclave key), `hardware` (the key never leaves the enclave). | One Dart enum with the union of the values, each documented with its platform. The app decides what level it accepts. The plugin only reports it. | Phase 0 |
| D12 | Decided: `HardwareKey` on Android lets the app choose `strongBox` or `trustedEnvironment` (TEE or StrongBox). If the hardware or the key purpose is not supported, the class throws `algorithmNotSupported`. What Kotlin does today (checked in `AndroidKeyStore.spec` and `VaultCall.mapFailure`): with `strongBoxBacked: true` it asks for StrongBox, and a device without it throws `STRONG_BOX_NOT_SUPPORTED` with no software fallback. With `strongBoxBacked: false` it accepts any key, software included, and only `getKeyInfo` reports the level (`SOFTWARE`, `SECURE_HARDWARE`, `TRUSTED_ENVIRONMENT`, `STRONG_BOX`, `UNKNOWN`). So `strongBox` works with Kotlin as it is, and `trustedEnvironment` does not: nothing stops a software key. | Ask the Kotlin library for the enforcement, inside the library and before the key exists: an option that makes `generateKey` throw (and leave no key) when the key is not in hardware. Accept `TRUSTED_ENVIRONMENT`, `STRONG_BOX` and `SECURE_HARDWARE` (the level that Android below 12 reports), and fail on `SOFTWARE` and `UNKNOWN`. Until Kotlin has it, `trustedEnvironment` throws `algorithmNotSupported` and only `strongBox` works. No plugin check, as you decided. Two things to test on a real device: whether StrongBox accepts a P-256 key for key agreement, and which exception Android throws when it does not. Kotlin maps only `StrongBoxUnavailableException` to `STRONG_BOX_NOT_SUPPORTED`, so another exception arrives as `UNKNOWN`. If so, ask Kotlin to map it to `ALGORITHM_NOT_SUPPORTED`, because the plugin must not guess from the message. | Phases 4, 5 |
| D13 | The name of the AES, RSA and Ed25519 second class. You kept `CryptoVaultAesHardwareKey`, but "KeyStore" is the Android word and you asked for neutral names where a class serves both platforms. On iOS these keys are stored wrapped in the Keychain, which is also a store for keys, so the word is not wrong, only Android-flavoured. | Decided on 2026-12-21 for AES and Ed25519: `CryptoVaultAesHardwareKey` and `CryptoVaultEd25519HardwareKey`. RSA keeps `...KeyStore` until Phase 2. If you want no platform word, I suggest `ProtectedKey`: the platform protects the key, and it does not promise hardware. | Phase 0 |
| D14 | Decided on 2026-12-21: keep the difference. Kotlin refuses a plain text over 16 MiB (`INVALID_ARGUMENT`) and a payload that is too long. Swift has no limit. | Android and `CryptoVaultAes` stop at 16 MiB. The iOS key store adds no limit, because an adapter adds no check. A payload over 16 MiB made on iOS is refused on the other two. Documented in the README. | Phase 1 |
| D15 | A wrong key size on decrypt: Kotlin throws `INVALID_KEY`, Swift throws its one decryption error. | `CryptoVaultAes` follows Kotlin (`invalidKey`). On iOS the key never comes from Dart, so the case cannot happen there. No library change asked. | Phase 1 |
| D16 | Swift `WrappingKey` needs `requireHardware` and `userAuthentication` at construction, and reads them only in `generateKey`. | The adapter passes `false` and `none` for `wrap`, `unwrap` and `deleteKey`. Ask the Swift library for an initializer that does not need them. | none |
| D17 | iOS `keyUnavailable` covers both a missing key and a lost one. | The adapter maps it from its own state: nothing saved under the alias is `keyNotFound`, saved bytes that the wrapping key cannot open are `keyPermanentlyInvalidated`. It never reads the message. Applies to the AES hardware key and to Ed25519, where the adapter uses `keyInfo()` for the same test. Check it again when RSA moves to the same pattern. | Phase 1 |
| D18 | Decided with the plan on 2026-12-21. The message size limit of Ed25519 signing differs: Swift 1 MiB by default (set in `Ed25519Configuration`, read at `sign`), Kotlin Keystore 16 KiB, Kotlin and Dart software 16 MiB. | The differences stay and are documented in the README, as in D14. The iOS adapter keeps no state, so the Swift limit would have to travel with every `sign` call. It is not added: iOS uses the Swift default. Ask again if an app needs another limit. | none |
| D19 | Ed25519 verify results. Kotlin returns `false` for a bad signature and throws `INVALID_KEY` for a public key that is not a canonical point or has small order. Swift throws one error for both. | The Dart software class follows Kotlin. A bad key length, a non-canonical key and a small-order key throw `invalidKey`. A point that is not on the curve gives `false`, where Kotlin throws. The plugin never calls the Swift verifier. | none |
| D20 | P-256 public key form. Since Swift `ad65326` the Swift library gives the app the choice (`.x963`, 65 bytes, or `.subjectPublicKeyInfo`, 91 bytes, no default). Kotlin gives X.509 only. Swift also accepts a peer key in either form, and Kotlin accepts only the 91-byte form. | Decided with the Phase 5 plan: the API uses X.509 (91 bytes) on both platforms. The iOS adapter passes `.subjectPublicKeyInfo` as a fixed value. The plugin adds no check, so a 65-byte peer key works on iOS and fails with `invalidKey` on Android. The README says to send 91 bytes. Inside `info` the app uses the 65-byte point, and the example does. | Phase 5 |
| D21 | ECDH API shape. Kotlin gives `salt` a default and `info` may be empty. Swift takes both as required. Swift reports every agreement failure as `keyAgreementFailed`. Swift returns the key as a `SymmetricKey`. | `salt` is required and may be empty (a salt is contract, and the plugin sets no contract default). `info` may be empty. No API returns the raw shared secret. The iOS adapter maps `keyAgreementFailed` to `INVALID_KEY`, because on a stored key the only causes are a bad peer key or a failed agreement, and Kotlin reports a bad peer key the same way. `keyUnavailable` is split with `keyInfo()` as in D17. The `SymmetricKey` is copied into `Data`, which adds no bytes. | Phase 5 |
| D22 | Decided on 2026-12-21 with the HPKE plan. iOS key registry. Swift `HPKEKeyPair` keeps its private key inside the object, has no stored form and opens once, so the iOS adapter holds the live pairs in a dictionary by id, guarded by a lock, between `generateKey` and `decrypt`. | This is the second exception to "an adapter keeps no state", after D3. `decrypt` removes the entry before it calls Swift, so a pair opens once. `releaseKey` drops a pair that never opens. An id that is not in the registry is `keyNotFound`, which also covers a pair that was already opened. The registry is in `HpkeHostApiImpl.swift` and nowhere else. | Phase 6 |
| D23 | Decided on 2026-12-21 with the HPKE plan. Differences that stay and go in the README. Kotlin refuses a plain text over 16 MiB and Swift has no limit. Swift opens a pair once and Kotlin does not enforce it. Swift reports a bad recipient key as `encryptionFailed`, which maps to `unknown`, where Kotlin reports `invalidKey`. Swift needs iOS 17 and has X25519 only. | The adapters add no check to level them out, as in D14. Below iOS 17 `isSupported` is `false` and the other calls throw `algorithmNotSupported`. X-Wing on iOS throws `algorithmNotSupported` with no library call. Ask Swift for a finer seal error if an app needs it. | Phase 6 |
| D24 | Decided on 2026-12-23. RSA hardware keys are `CryptoVaultRsaOaepHardwareKey` and `CryptoVaultRsaPssHardwareKey`, in place of `CryptoVaultRsaKeyStore`. OAEP uses MGF1 SHA-256 everywhere (Kotlin `249cf7a`), so Keystore decryption needs API 35. The iOS adapter chains `CryptoVaultRSAOaep` or `CryptoVaultRSAPSS`, `CryptoVaultECIES` and `CryptoVaultKeychainManager`, as in D3. Swift returns PKCS#1 public keys and the Dart side writes them as X.509. Swift does not stop one identifier from being used by both classes. | Done | RSA hardware key |
| D25 | Decided on 2026-12-23. `CryptoVaultP256` and `CryptoVaultP256HardwareKey` are renamed `CryptoVaultEcdh` and `CryptoVaultEcdhHardwareKey`. iOS uses `CryptoVaultECDH`, `CryptoVaultECIES.publicKey` and `CryptoVaultSEKeyManager`. Swift takes and returns the 65-byte point, so Dart sends the peer key in both forms and writes the returned point as X.509. Swift cannot delete a Secure Enclave key, so `deleteKey` reports `UNIMPLEMENTED` on iOS. Also: `CryptoVaultHPKE` now takes private key bytes, so the key registry of D22 is gone. | Ask Swift for a delete. | Done |
| D26 | Decided on 2026-12-23. `CryptoVaultX25519AndroidKeyStore` is renamed `CryptoVaultX25519HardwareKey` and works on iOS: the adapter chains `CryptoVaultX25519`, `CryptoVaultECIES` and `CryptoVaultKeychainManager`. Swift cannot read the public key from an X25519 private key, so `getPublicKey` reports `UNIMPLEMENTED` on iOS. Android cannot promise hardware for this key. | Ask Swift for a public key function. | Done |
| D27 | Decided on 2026-12-23. `CryptoVaultEc` and `CryptoVaultEcKeyStore` are replaced by `CryptoVaultEcdsa` and `CryptoVaultEcdsaHardwareKey`. Forms follow D4: raw 64-byte signatures and X.509 public keys. Swift returns DER signatures and 65-byte points, so Dart converts both. `deleteKey` reports `UNIMPLEMENTED` on iOS. | Ask Swift for a delete. | Done |
| D28 | Decided on 2026-12-23. `CryptoVaultKeyManager` has `isHardwareKeySupported()` (Android: the Kotlin function of the same name; iOS: Secure Enclave) and `getKeyProtectionLevel(identifier)`, Android only for now, so iOS throws `algorithmNotSupported`. Kotlin still cannot require the TEE when it makes a key, so D12 stays open. | Ask Swift for a level query if iOS needs one. | Done |
| D29 | Open, found on 2026-12-23 in Swift `cedc26d`. `CryptoVaultKeychainManager` now saves under the service `com.fadlurahmanfdev.cryptovault`, so iOS keys saved by an older build are not found (`keyNotFound`). `messageTooLarge` is gone and `keyLocked` is new (mapped to `userNotAuthenticated`). Swift can now delete a Secure Enclave key, so ECDH and ECDSA `deleteKey` can be implemented on iOS. | Make new keys. Implement the delete. | none |

## 7. Phases

Each phase ends when: unit tests pass (`flutter test`), `flutter analyze` is clean, the example app and its integration test run on Android and iOS, the README, CHANGELOG and KDoc/DartDoc match the code, and the decision IDs it depends on are answered.

| Phase | Work | Needs |
|---|---|---|
| 0 | Layout (D8), `pubspec.yaml` constraints (D9), names (D10, D13), protection level enum (D11), error mapping table with tests, `.fvmrc` or `setup.sh` kept on 3.41.6, adapter rules checked by a grep in CI, example app moved to `domain/{contract,flow,recipient,runner}` | D8, D9, D10, D11, D13 |
| 1 | Done 2026-12-21, except an Android device run and the Kotlin vector copy. AES: `CryptoVaultAes` (software) in Dart with `AesGcm`. `CryptoVaultAesHardwareKey` keeps its name (D13). Version byte removed from iOS. Raw `SecKey` code deleted. iOS follows D3. The example flow shows the contract (`aad`, version, key ID, rotation). The shared vector file passes in Dart, Kotlin and Swift | D1, D2, D3 |
| 2 | RSA: software OAEP `wrapKey`, `unwrapKey` and PSS `sign`, `verify` in Dart. `CryptoVaultRsaKeyStore` by alias: Keystore on Android, `RSAUnwrappingKey` and `RSASigner` on iOS | D1, D7, D13 |
| 3 | Done 2026-12-21, except an Android device run and the Kotlin vector copy. Ed25519: software in Dart with the strict profile. `CryptoVaultEd25519HardwareKey` by alias: Android needs API 33, reported as `algorithmNotSupported` below; `Ed25519Signer` on iOS with `requireHardware: true`. Verify with a public key in Dart. The example shows the contract, a key registry and a single-use challenge | D1, D13 |
| 4 | ECDSA P-256: software in Dart, `CryptoVaultEcdsaHardwareKey` by alias with the fixed forms of D4. iOS passes `requireHardware: true`. Android options take `hardwareLevel`. iOS options hold `twinPolicy` and `maximumMessageByteCount`. `trustedEnvironment` waits for Kotlin (D12) | D1, D4, D12 |
| 5 | Done 2026-12-21, except an Android device run, a run on a device with a Secure Enclave and the Kotlin vector copy. ECDH: `CryptoVaultX25519` and `CryptoVaultP256` (software) in Dart with `Hkdf`, both passing the shared vectors of Swift `ad65326`. `CryptoVaultP256HardwareKey` on both platforms, with `hardwareLevel` required on Android (`trustedEnvironment` throws `algorithmNotSupported`, D12). `CryptoVaultX25519AndroidKeyStore` on Android only (D6). `salt` is required and `info` may be empty (D21). ECIES, `generateSharedSecret` and the old EC `deriveAesKey` are removed. The example flow shows the contract (challenge, signed transcript, labels, one key per direction) | D1, D6, D12, D20, D21 |
| 6 | Done 2026-12-21, except an Android device run, an X-Wing run and the cross-platform check. HPKE: native on both platforms through `HpkeHostApi` (D5). X25519 on both (iOS 17), X-Wing on Android, `isSupported` per suite. `CryptoVaultHpkeKeyPair` is opaque, with `dispose()` (D22). `info` only, no `aad`. The hand-built Dart key schedule and the hand-written HKDF are deleted. The example shows the contract (challenge, bound `info`, payload header). The iOS simulator run passes | D5, D22, D23 |
| 7 | Release gate from section 5: tags, remove `mavenLocal()`, publish dry run | all |

Code that breaks the stop rule (hand-built HPKE, HKDF and ECIES in Dart, raw `SecKey` wrapping on iOS) is removed in the phase that replaces it, never before, so the plugin always builds.

## 8. Tests

- Dart unit tests mock the generated Pigeon API (`flutter test`). They check mapping, error codes, and that no contract value gets a default. Software-key tests need no mock, because Dart does the work.
- Dart against native: each software scheme runs the same known-answer vectors in Dart, Kotlin and Swift, and a payload made in Dart opens on both native libraries.
- Platform config: a test per options class that a field needed by one platform is not read by the other, and that a required field missing on its own platform throws `invalidArgument`.
- Known-answer vectors live in `test/vectors/` (one exists, `aes-gcm-v1.json`). They come from outside sources (RFC, NIST), never from this plugin. The native libraries run the same vectors in their own repositories.
- Integration tests in `example/integration_test` run on a device: round trip, swapped roles, wrong key, changed byte, wrong length, wrong context.
- A cross-platform check for each scheme: bytes made on Android open on iOS and the other way around. This is the test that would have caught the AES version byte.
- Keystore and Secure Enclave paths need a real device or an emulator with a lock screen. The iOS Simulator has no Secure Enclave, so only the software wrapping path of the key-kept-by-the-platform classes runs there. Every `HardwareKey` class has a test that expects `algorithmNotSupported` where hardware is missing, on each Android level the app can choose. Run them on a phone with StrongBox, a phone with a TEE only, and the emulator.

## 9. Risks

- Kotlin 4.0.0 and the Swift main branch are moving. A signature change in either breaks the adapter at compile time, which is the intended signal. Pin the exact commit in the PR description of each phase.
- Swift ships no tag. `branch: "main"` can change under a consumer between two builds, so a CI cache or a lock file (`Package.resolved`) matters.
- A lost wrapping key makes a wrapped iOS key unrecoverable. The same holds for a Keystore key after a biometric change. The plugin reports it and does not hide it.
- Dart cannot erase `Uint8List` copies. Software keys in Dart are exportable by design. Use a hardware key class when the key must not leave the device.
- Packages in Dart are third-party code in the crypto path. Pin the versions, read their changelogs on every upgrade, and keep the vectors in CI.
- The `HardwareKey` classes fail on the iOS Simulator, on the Android emulator, on an Android phone that lacks the chosen level (StrongBox, or any secure hardware), and on any device without the hardware. That is the intended behaviour. Examples and tests for them need a real device, and the example app shows the error.
- A key kept by the platform on iOS is plain bytes in memory during each call. The doc comment says so, and the returned level is `hardwareWrapped`, never `hardware`.
- HPKE needs iOS 17 on iOS and Android 17 (or 12+ with SDK extension 22) for X-Wing. The Swift key registry lives in memory, so a pair that is never disposed stays until the app ends. The Dart pair zeroes only its own copy of the Android key bytes.
