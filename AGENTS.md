# AGENTS.md

Guidance for any AI coding agent (Claude Code, Codex, Cursor, Copilot, Gemini CLI, Windsurf, Aider, or a chat model). It is the single source of truth for this repository. `CLAUDE.md` only points here.

Read `doc/grand_design.md` before you change anything. It holds the design, the native capability table and the open decisions (D1 to D13).

## Project

`crypto_vault` is a Flutter plugin for cryptography on Android and iOS. It contains no algorithm code. Two native libraries do the work and the plugin connects them to Dart.

| Item | Value |
|---|---|
| Dart package | `crypto_vault` (`lib/crypto_vault.dart` is the only public import) |
| Flutter / Dart | Flutter 3.41.6, Dart 3.11.4 (`fvm use 3.41.6`) |
| Android native library | `com.fadlurahmanfdev:crypto_vault` from `kotlin_feature_crypto` |
| iOS native library | product `CryptoVault` from `swift_feature_crypto`, through Swift Package Manager |
| Channel | Pigeon (pinned 27.3.0), source in `pigeons/crypto_vault_api.dart` |
| Android | minSdk 24, package `com.fadlurahmanfdev.crypto_vault_flutter` |
| iOS | 16.0 or later |

### Native library versions

| Phase | Android | iOS |
|---|---|---|
| Testing (now) | `mavenLocal()`, built from branch `refactor/4.0.0` of `kotlin_feature_crypto` | `branch: "main"` in `ios/crypto_vault/Package.swift` |
| Publish to pub.dev | tag on Maven Central, no `mavenLocal()` | tag, `from:` or `exact:` |

Never put a branch dependency in a release. Do not change either pin unless the user asks. The release steps are in section 5 of `doc/grand_design.md`.

## Commands

```bash
fvm use 3.41.6 && flutter pub get                       # set up
flutter analyze                                         # static analysis
flutter test                                            # Dart unit tests
dart run pigeon --input pigeons/crypto_vault_api.dart   # regenerate Dart, Kotlin and Swift channel code
cd example && flutter test integration_test             # device tests, needs an emulator or device
```

Before you finish a change, `flutter analyze` and `flutter test` must pass. After a change to `pigeons/crypto_vault_api.dart`, run Pigeon and commit the generated files.

## Who owns what

The plugin is the app to the native libraries and the library to the Flutter app. It owns the bridge only.

- If the algorithm needs it, the native library owns it. The plugin passes it through.
- If the algorithm does not need it, the Flutter app owns it. Each app has its own contract. The plugin takes it as a parameter and passes the bytes unchanged.
- The plugin owns Pigeon messages, type mapping, error mapping, threading and the shared Dart error type.

| | Flow (native library) | Contract (Flutter app) |
|---|---|---|
| What | Suite, key and input checks, nonce, uniform error, key custody primitives | `aad`, HKDF `info` and `salt`, signed bytes, labels, version bytes, key IDs, payload layout, rotation, replay protection |
| Where | `crypto_vault` (Kotlin), `CryptoVault` (Swift) | The example app, and the user's own app |

The plugin never adds a label, version, header, field or default of its own, and never builds `aad`, `info`, salt or signed bytes.

Sort a new value with these questions, in order:

1. Could a server that knows only the standard open or verify these bytes with a standard library? If not, it is contract. Keep it out of the plugin.
2. Does the algorithm need it to be safe or correct? Then it is flow and a native library already has it.
3. Is it a choice between standard forms (raw or DER signature)? Then it is contract. Use the one form the native libraries fix, and document it.
4. Is it a platform limit (minimum API level, Keystore size limit)? Then it is flow. Document it and surface it as an error.
5. Does it exist in only one native library, or do the two behave differently? Go to the stop rule.

## Stop rule

Do not write your own algorithm process. Not in Kotlin, not in Swift, not in Dart. Using a vetted Dart package for a software key is not writing your own. Assembling primitives into a protocol by hand is.

When a needed feature is missing from a native library, when the two libraries disagree, or when a library has a bug:

1. Stop the work on that item.
2. Add the gap to section 6 of `doc/grand_design.md`, with what each library does and your recommendation.
3. Ask the user. Offer these options: change the native library, narrow the Dart API to what both cover, or mark the algorithm unsupported on one platform.
4. Continue with other items that do not depend on the answer.

When you are unsure which side owns something, do not guess. Ask.

Examples of what counts as your own algorithm process: wrapping a key with a raw `SecKey` call, converting a signature to DER in an adapter, prefixing a version byte, building an HPKE key schedule, ECIES or a custom HKDF in Dart, a retry loop around a decrypt.

## Dart first for software keys

If Dart can do an operation with a key the app holds as bytes, do it in Dart with a vetted package. No Pigeon call, no native code. Native code is for keys under platform protection, for HPKE (both suites, no vetted Dart package exists) and for features that exist on one platform only.

- A vetted package is on pub.dev from a verified publisher and is used as intended. The maintainer approves each one. Today: `cryptography` and `pointycastle`.
- Set every parameter explicitly (OAEP hash, MGF1 hash, PSS salt length, signature form, HKDF inputs). Never rely on a package default.
- Dart output must equal native output. Run the same known-answer vectors in Dart and in both native libraries.
- Say in the doc comment that Dart cannot erase key bytes.

## The example app owns the contract

The plugin provides functions. The example app shows the best practice and owns the contract, the flow and the order.

- Layout: `example/lib/domain/{contract,flow,recipient,runner}` and `presentation`. Section 2 of `doc/grand_design.md` says what goes in each.
- A label, version byte, key ID, `aad` layout, account name or rotation rule lives in `domain/contract`, never in `lib/`.
- Each scheme screen shows "Flow:" (the raw plugin call) and "Best practice:" (the call wrapped in the contract).
- The order of steps (generate, wrap, store, load, unwrap, rotate) lives in `domain/flow`. The plugin chains steps in one place only: the iOS AES key store (see Native adapters).

## Platform config

- Needed by both platforms with the same meaning: a standard named parameter.
- Needed by Android only: a field of `CryptoVault<Scheme>AndroidKeyOptions`.
- Needed by iOS only: a field of `CryptoVault<Scheme>IosKeyOptions`.
- Needed by both with a different meaning or type: one field in each options class. Never one field that a platform ignores or reads differently.
- The plugin sets no default of its own. If the native library has a default, the Dart field is nullable and the library default applies. If it has none, the field is required on that platform and a missing value throws `invalidArgument`.
- The adapter reads its own platform's options and ignores the other.
- A function that exists on one platform only lives in a class named for that platform, and the other platform throws `algorithmNotSupported`.

## Names

- Do not put `KeyStore`, `Keychain`, `SecureEnclave` or `StrongBox` in the name of a class or function that serves both platforms. They are one platform's words.
- `HardwareKey` means the platform protects the private key with secure hardware. Either the key lives in the hardware (ECDSA P-256 and P-256 agreement) or a key in the hardware wraps it (`CryptoVaultAesHardwareKey` and `CryptoVaultEd25519HardwareKey`, because the iOS Secure Enclave holds P-256 keys only). The class throws `algorithmNotSupported` when hardware is missing. It has no software fallback and no option to allow one. On iOS the class passes `requireHardware: true`, fixed, and it is not an options field. For ECDSA P-256 and P-256 agreement on Android the app chooses `hardwareLevel` (`strongBox` or `trustedEnvironment`) in the Android options, and the field is required. Each native library throws on its own, and the plugin adds no check (D12). `trustedEnvironment` needs a Kotlin change first and throws `algorithmNotSupported` until then. Android cannot promise hardware for AES and Ed25519 keys until Kotlin enforces it, and the doc comment says so.
- A key kept by the platform for RSA (`...RsaKeyStore`) may be wrapped by a software key and must report its protection level. D13 may rename it.
- Every scheme has a software class (`CryptoVaultAes`, `CryptoVaultRsa`, ...) that runs in Dart, takes key bytes and holds every public-key-only operation. The second class takes an alias, never returns a private key, and is the default that the README and the example lead with.
- Both classes use the same operation names and byte forms. A platform that cannot offer the second class throws `algorithmNotSupported`.
- One key serves one purpose, so signing and agreement are separate classes (`CryptoVaultEcdsa`, `CryptoVaultP256`).
- A platform word is correct in a name when the function exists on that platform only. `CryptoVaultX25519AndroidKeyStore` is the example: the Swift library has no X25519 key that stays between launches, so the iOS adapter throws `algorithmNotSupported` for every method.

## Pigeon

Every call from Dart to native goes through Pigeon. The rules are in section 5 of `doc/grand_design.md`. The short form:

- No hand-written `MethodChannel` or map-based message. `pigeons/crypto_vault_api.dart` is the only channel description.
- `@HostApi` only. Every crypto method has `@TaskQueue(type: TaskQueueType.serialBackgroundThread)`.
- Messages use plain typed fields. No `Map`, no untyped `Object`.
- One Android options message and one iOS options message per scheme. Dart sends both, each adapter reads its own.
- Never edit `*.g.dart`, `Messages.g.kt` or `Messages.g.swift`. Regenerate and commit them. CI fails if the generated files are out of date.
- A public type never exposes a Pigeon message.
- Do not change the pinned `pigeon` version unless the user asks.

## Native adapters

Adapters are the classes that implement the generated Pigeon interfaces (`*HostApiImpl` in Kotlin and Swift).

An adapter may convert Pigeon types to library types and back, call one library function, map a library error to a plugin error code, and pick the thread with `@TaskQueue`.

An adapter must not:

- call `Cipher`, `Signature`, `KeyAgreement`, `MessageDigest`, Tink, CryptoKit or `SecKey*` crypto functions directly
- concatenate, prefix, split or re-encode bytes
- give a contract value a default
- retry, cache keys, or keep state between calls
- turn a thrown error into `null`, `false` or an empty value

One adapter chains Swift library parts: `AesHardwareKeyHostApiImpl.swift` runs `AESGCMCipher.generateKey`, `WrappingKey.wrap`, `KeychainDataStore.save` and the matching unwrap in one file (D3). It uses library types only, never raw Security calls, and saves the wrapped bytes with no version or header. No other adapter chains library parts.

One adapter keeps state between calls: `HpkeHostApiImpl.swift` holds the live `HPKEKeyPair` objects by id (D22), because the Swift library gives no stored form for the private key. `decrypt` removes the pair before it opens. No other adapter keeps state.

Check before you finish:

```bash
grep -rnE "SecKey(Create|Copy)|CCCrypt|SecKeyCreateEncryptedData|javax\.crypto|java\.security\.Signature" ios/ android/src
```

Any hit in adapter code needs a reason in the PR, or a fix.

## Dart rules

- Public API takes and returns plain values: `Uint8List`, `String`, `bool`, enums, small immutable classes. A key held by the platform is referred to by alias.
- A public type never exposes a generated Pigeon type. Pigeon messages are internal. Map public config to messages on the way in and messages to public models on the way out.
- Name things after the operation (`encrypt`, `decrypt`, `sign`, `verify`, `deriveAesKey`), never after a role (sender, recipient, initiator, responder, ephemeral). A key does not know if it is short-lived.
- Every public API throws `CryptoVaultException` with a `CryptoVaultErrorCode`. Wrap every native call with `platformCall` in `lib/src/platform`.
- Put tunable settings in option classes with defaults for platform settings only (StrongBox, biometry), so a parameter can be added without breaking callers. Never default a contract value.
- Prefer `final` fields, immutable models and `const` constructors. Keep files small and focused.
- Layout follows the `flutter-plugin` skill: `lib/src/{api,model,exception,config,internal}`, generated Dart under `internal`, `test/` mirrors `lib/src`. AES, Ed25519, ECDH and HPKE follow it already (`api`, `config`, `internal`, `model`). The other schemes still use `lib/src/<scheme>/` until Phase 0, see D8.
- Every public function has `///` documentation, split into "What this does (flow)" and "What your app decides (contract)".

## Both halves, any party

- Every scheme exposes both halves: sign and verify, encrypt and decrypt, create a key pair and agree. Where a native library has only one half on a platform, that is a gap for the stop rule.
- Add a test where two parties swap roles and still agree or verify.
- Add a cross-platform test: bytes made on Android open on iOS and the other way round.

## Tests

- Dart unit tests mock the generated Pigeon API. They check mapping, error codes and that no contract value has a default. Software-key code runs without a mock.
- A test per options class: a field of one platform is not read by the other, and a required field missing on its own platform throws `invalidArgument`.
- Known-answer vectors go in `test/vectors/`. They come from an outside source (RFC, NIST, OpenSSL). Do not generate expected values with this plugin or with the native libraries.
- Every scheme has failure cases: wrong key, changed byte, wrong length, wrong context, and an alias that does not exist.
- The iOS Simulator has no Secure Enclave. Test the hardware path on a device.

## Documentation

- `README.md` is for users of the plugin. Include a minimal example for each algorithm, explain every `CryptoVaultErrorCode`, and add a migration note for every breaking change. Every code block must match the real API.
- `CHANGELOG.md` records each release with Add, Changed and Removed.
- `doc/grand_design.md` is the design and the list of open decisions. Update it when a decision is made, and write the answer next to the ID.
- Write plain prose. No contrast framing ("not X but Y"), no closing one-liners, no dashes as connectors, no bold labels, no inflated claims. Use basic English words.
- The `cryptography` skill has one practice file per scheme and a Flutter platform file. Read the practice file for the scheme before you write code, and `platforms/flutter.md` for the Dart side. If the skill says TODO, check it with a test before you rely on it.

## How to work in this repository

- Plan first. For a design or API change, show a plan and wait for approval before you edit code.
- Check the facts in the native library source and docs. Do not guess a signature, a limit or a default.
- Work one phase at a time, in the order in `doc/grand_design.md`. Do not start a phase whose decisions are open.
- Keep the plugin building after every commit. Remove the old Dart-only code in the same phase that replaces it, not before.
- Do not change the plugin version (`pubspec.yaml`, `android/build.gradle.kts`, `ios/crypto_vault.podspec`) unless the user asks.
- Do not commit, push or tag unless the user asks.
