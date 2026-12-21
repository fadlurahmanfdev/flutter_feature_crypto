import 'package:pigeon/pigeon.dart';

// Regenerate with: dart run pigeon --input pigeons/crypto_vault_api.dart
@ConfigurePigeon(
  PigeonOptions(
    dartOut: 'lib/src/platform/messages.g.dart',
    dartPackageName: 'crypto_vault',
    kotlinOut:
        'android/src/main/kotlin/com/fadlurahmanfdev/crypto_vault_flutter/Messages.g.kt',
    kotlinOptions: KotlinOptions(
      package: 'com.fadlurahmanfdev.crypto_vault_flutter',
      errorClassName: 'CryptoVaultFlutterError',
    ),
    swiftOut: 'ios/crypto_vault/Sources/crypto_vault/Messages.g.swift',
    swiftOptions: SwiftOptions(errorClassName: 'CryptoVaultPigeonError'),
  ),
)
enum IosUserAuthenticationMessage { none, userPresence, biometryCurrentSet }

enum IosDataAccessibilityMessage {
  whenUnlockedThisDeviceOnly,
  afterFirstUnlockThisDeviceOnly,
}

/// Every field is optional because Kotlin has a default for each of them.
class AndroidAesKeyOptionsMessage {
  AndroidAesKeyOptionsMessage({
    this.strongBoxBacked,
    this.unlockedDeviceRequired,
    this.userAuthenticationValiditySeconds,
  });

  bool? strongBoxBacked;
  bool? unlockedDeviceRequired;
  int? userAuthenticationValiditySeconds;
}

/// Swift has no default for any of these, so each one is required. The hardware
/// key class fixes `requireHardware` to true, so it is not a field.
class IosAesKeyOptionsMessage {
  IosAesKeyOptionsMessage({
    required this.userAuthentication,
    required this.dataAccessibility,
  });

  IosUserAuthenticationMessage userAuthentication;
  IosDataAccessibilityMessage dataAccessibility;
}

class AesKeyOptionsMessage {
  AesKeyOptionsMessage({required this.android, required this.ios});

  AndroidAesKeyOptionsMessage android;
  IosAesKeyOptionsMessage ios;
}

@HostApi()
abstract class AesHardwareKeyHostApi {
  @TaskQueue(type: TaskQueueType.serialBackgroundThread)
  void generateKey(String alias, AesKeyOptionsMessage options);

  @TaskQueue(type: TaskQueueType.serialBackgroundThread)
  Uint8List encrypt(String alias, Uint8List plainText, Uint8List aad);

  @TaskQueue(type: TaskQueueType.serialBackgroundThread)
  Uint8List decrypt(String alias, Uint8List payload, Uint8List aad);

  @TaskQueue(type: TaskQueueType.serialBackgroundThread)
  bool isKeyExist(String alias);

  @TaskQueue(type: TaskQueueType.serialBackgroundThread)
  void deleteKey(String alias);
}

@HostApi()
abstract class KeyManagerHostApi {
  @TaskQueue(type: TaskQueueType.serialBackgroundThread)
  bool isStrongBoxSupported();
}

enum RsaEncryptionPaddingMessage { oaepSha256, pkcs1 }

enum RsaSignaturePaddingMessage { pss, pkcs1 }

class RsaKeyOptionsMessage {
  RsaKeyOptionsMessage({
    required this.keySize,
    required this.encryptionPadding,
    required this.signaturePadding,
    required this.strongBoxBacked,
    this.userAuthenticationValiditySeconds,
  });

  int keySize;
  RsaEncryptionPaddingMessage encryptionPadding;
  RsaSignaturePaddingMessage signaturePadding;
  bool strongBoxBacked;
  int? userAuthenticationValiditySeconds;
}

@HostApi()
abstract class RsaKeyStoreHostApi {
  @TaskQueue(type: TaskQueueType.serialBackgroundThread)
  Uint8List generateKey(String alias, RsaKeyOptionsMessage options);

  @TaskQueue(type: TaskQueueType.serialBackgroundThread)
  Uint8List getPublicKey(String alias);

  @TaskQueue(type: TaskQueueType.serialBackgroundThread)
  Uint8List encrypt(
    String alias,
    Uint8List plainText,
    RsaEncryptionPaddingMessage padding,
  );

  @TaskQueue(type: TaskQueueType.serialBackgroundThread)
  Uint8List decrypt(
    String alias,
    Uint8List encrypted,
    RsaEncryptionPaddingMessage padding,
  );

  @TaskQueue(type: TaskQueueType.serialBackgroundThread)
  Uint8List sign(
    String alias,
    Uint8List data,
    RsaSignaturePaddingMessage padding,
  );

  @TaskQueue(type: TaskQueueType.serialBackgroundThread)
  bool verify(
    String alias,
    Uint8List data,
    Uint8List signature,
    RsaSignaturePaddingMessage padding,
  );

  @TaskQueue(type: TaskQueueType.serialBackgroundThread)
  bool isKeyExist(String alias);

  @TaskQueue(type: TaskQueueType.serialBackgroundThread)
  void deleteKey(String alias);
}

/// Every field is optional because Kotlin has a default for each of them.
/// StrongBox is not a field, because Kotlin refuses it for Ed25519.
class AndroidEd25519KeyOptionsMessage {
  AndroidEd25519KeyOptionsMessage({
    this.unlockedDeviceRequired,
    this.userAuthenticationValiditySeconds,
  });

  bool? unlockedDeviceRequired;
  int? userAuthenticationValiditySeconds;
}

/// Swift has no setting that iOS needs from the app, so there is no iOS message.
class Ed25519KeyOptionsMessage {
  Ed25519KeyOptionsMessage({required this.android});

  AndroidEd25519KeyOptionsMessage android;
}

@HostApi()
abstract class Ed25519HardwareKeyHostApi {
  @TaskQueue(type: TaskQueueType.serialBackgroundThread)
  Uint8List generateKey(String alias, Ed25519KeyOptionsMessage options);

  @TaskQueue(type: TaskQueueType.serialBackgroundThread)
  Uint8List getPublicKey(String alias);

  @TaskQueue(type: TaskQueueType.serialBackgroundThread)
  Uint8List sign(String alias, Uint8List data);

  @TaskQueue(type: TaskQueueType.serialBackgroundThread)
  bool isKeyExist(String alias);

  @TaskQueue(type: TaskQueueType.serialBackgroundThread)
  void deleteKey(String alias);
}

/// Kotlin refuses StrongBox for X25519, so it is not a field. X25519 by alias
/// exists on Android only.
class AndroidX25519KeyOptionsMessage {
  AndroidX25519KeyOptionsMessage({
    this.unlockedDeviceRequired,
    this.userAuthenticationValiditySeconds,
  });

  bool? unlockedDeviceRequired;
  int? userAuthenticationValiditySeconds;
}

@HostApi()
abstract class X25519AndroidKeyStoreHostApi {
  @TaskQueue(type: TaskQueueType.serialBackgroundThread)
  Uint8List generateKey(String alias, AndroidX25519KeyOptionsMessage options);

  @TaskQueue(type: TaskQueueType.serialBackgroundThread)
  Uint8List getPublicKey(String alias);

  @TaskQueue(type: TaskQueueType.serialBackgroundThread)
  Uint8List deriveAesKey(
    String alias,
    Uint8List peerPublicKey,
    Uint8List info,
    Uint8List salt,
  );

  @TaskQueue(type: TaskQueueType.serialBackgroundThread)
  bool isKeyExist(String alias);

  @TaskQueue(type: TaskQueueType.serialBackgroundThread)
  void deleteKey(String alias);
}

/// The Dart class maps `hardwareLevel` to `strongBoxBacked`. `trustedEnvironment`
/// never reaches native code, because Kotlin cannot enforce it yet (D12). iOS
/// has no setting that the app can set, so there is no iOS message.
class AndroidP256KeyOptionsMessage {
  AndroidP256KeyOptionsMessage({
    required this.strongBoxBacked,
    this.unlockedDeviceRequired,
    this.userAuthenticationValiditySeconds,
  });

  bool strongBoxBacked;
  bool? unlockedDeviceRequired;
  int? userAuthenticationValiditySeconds;
}

class P256KeyOptionsMessage {
  P256KeyOptionsMessage({required this.android});

  AndroidP256KeyOptionsMessage android;
}

@HostApi()
abstract class P256HardwareKeyHostApi {
  @TaskQueue(type: TaskQueueType.serialBackgroundThread)
  Uint8List generateKey(String alias, P256KeyOptionsMessage options);

  @TaskQueue(type: TaskQueueType.serialBackgroundThread)
  Uint8List getPublicKey(String alias);

  @TaskQueue(type: TaskQueueType.serialBackgroundThread)
  Uint8List deriveAesKey(
    String alias,
    Uint8List peerPublicKey,
    Uint8List info,
    Uint8List salt,
  );

  @TaskQueue(type: TaskQueueType.serialBackgroundThread)
  bool isKeyExist(String alias);

  @TaskQueue(type: TaskQueueType.serialBackgroundThread)
  void deleteKey(String alias);
}

enum HpkeSuiteMessage { x25519, xWing }

/// A key pair as the adapters see it. Kotlin has the private key as bytes, so
/// Android sends `privateKey` and no `handle`. Swift keeps the private key inside
/// an object that cannot be exported, so iOS sends a `handle` and no
/// `privateKey`. Each adapter reads its own field.
class HpkeKeyMessage {
  HpkeKeyMessage({
    required this.suite,
    required this.publicKey,
    this.privateKey,
    this.handle,
  });

  HpkeSuiteMessage suite;
  Uint8List publicKey;
  Uint8List? privateKey;
  String? handle;
}

/// HPKE (RFC 9180, base mode) for both suites. `aad` is not part of the channel:
/// Kotlin has none, and the Swift adapter leaves it empty.
@HostApi()
abstract class HpkeHostApi {
  @TaskQueue(type: TaskQueueType.serialBackgroundThread)
  bool isSupported(HpkeSuiteMessage suite);

  @TaskQueue(type: TaskQueueType.serialBackgroundThread)
  HpkeKeyMessage generateKey(HpkeSuiteMessage suite);

  @TaskQueue(type: TaskQueueType.serialBackgroundThread)
  Uint8List encrypt(
    Uint8List recipientPublicKey,
    Uint8List plainText,
    Uint8List info,
    HpkeSuiteMessage suite,
  );

  @TaskQueue(type: TaskQueueType.serialBackgroundThread)
  Uint8List decrypt(HpkeKeyMessage key, Uint8List encrypted, Uint8List info);

  /// Lets the native side forget a key pair that will not be used again. Android
  /// has nothing to forget.
  @TaskQueue(type: TaskQueueType.serialBackgroundThread)
  void releaseKey(HpkeKeyMessage key);
}

@HostApi()
abstract class EcKeyStoreHostApi {
  @TaskQueue(type: TaskQueueType.serialBackgroundThread)
  Uint8List generateKey(
    String alias,
    bool strongBoxBacked,
    int? userAuthenticationValiditySeconds,
  );

  @TaskQueue(type: TaskQueueType.serialBackgroundThread)
  Uint8List getPublicKey(String alias);

  @TaskQueue(type: TaskQueueType.serialBackgroundThread)
  Uint8List sign(String alias, Uint8List data);

  @TaskQueue(type: TaskQueueType.serialBackgroundThread)
  bool verify(String alias, Uint8List data, Uint8List signature);

  @TaskQueue(type: TaskQueueType.serialBackgroundThread)
  bool isKeyExist(String alias);

  @TaskQueue(type: TaskQueueType.serialBackgroundThread)
  void deleteKey(String alias);
}
