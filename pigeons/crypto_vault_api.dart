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

class AesKeyOptionsMessage {
  AesKeyOptionsMessage({required this.android});

  AndroidAesKeyOptionsMessage android;
}

@HostApi()
abstract class AesHardwareKeyHostApi {
  @TaskQueue(type: TaskQueueType.serialBackgroundThread)
  void generateKey(
      String identifier, String? iosService, AesKeyOptionsMessage options);

  @TaskQueue(type: TaskQueueType.serialBackgroundThread)
  Uint8List encrypt(String identifier, String? iosService, Uint8List plainText,
      Uint8List aad);

  @TaskQueue(type: TaskQueueType.serialBackgroundThread)
  Uint8List decrypt(
      String identifier, String? iosService, Uint8List payload, Uint8List aad);
}

enum KeyProtectionLevelMessage {
  software,
  secureHardware,
  trustedEnvironment,
  strongBox,
  unknown,
}

@HostApi()
abstract class KeyManagerHostApi {
  @TaskQueue(type: TaskQueueType.serialBackgroundThread)
  bool isHardwareKeySupported();

  @TaskQueue(type: TaskQueueType.serialBackgroundThread)
  KeyProtectionLevelMessage getKeyProtectionLevel(String identifier);

  /// [iosService] is read on iOS only.
  @TaskQueue(type: TaskQueueType.serialBackgroundThread)
  void deleteKey(String identifier, String? iosService);
}

/// Every field is optional because Kotlin has a default for each of them.
class AndroidRsaKeyOptionsMessage {
  AndroidRsaKeyOptionsMessage({
    this.strongBoxBacked,
    this.unlockedDeviceRequired,
    this.userAuthenticationValiditySeconds,
  });

  bool? strongBoxBacked;
  bool? unlockedDeviceRequired;
  int? userAuthenticationValiditySeconds;
}

/// Swift has no setting that iOS needs from the app, so there is no iOS message.
class RsaKeyOptionsMessage {
  RsaKeyOptionsMessage({required this.android});

  AndroidRsaKeyOptionsMessage android;
}

@HostApi()
abstract class RsaOaepHardwareKeyHostApi {
  @TaskQueue(type: TaskQueueType.serialBackgroundThread)
  Uint8List generateKey(
      String identifier, String? iosService, RsaKeyOptionsMessage options);

  @TaskQueue(type: TaskQueueType.serialBackgroundThread)
  Uint8List getPublicKey(String identifier, String? iosService);

  @TaskQueue(type: TaskQueueType.serialBackgroundThread)
  Uint8List decrypt(String identifier, String? iosService, Uint8List encrypted);
}

@HostApi()
abstract class RsaPssHardwareKeyHostApi {
  @TaskQueue(type: TaskQueueType.serialBackgroundThread)
  Uint8List generateKey(
      String identifier, String? iosService, RsaKeyOptionsMessage options);

  @TaskQueue(type: TaskQueueType.serialBackgroundThread)
  Uint8List getPublicKey(String identifier, String? iosService);

  @TaskQueue(type: TaskQueueType.serialBackgroundThread)
  Uint8List sign(String identifier, String? iosService, Uint8List data);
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
  Uint8List generateKey(
      String identifier, String? iosService, Ed25519KeyOptionsMessage options);

  @TaskQueue(type: TaskQueueType.serialBackgroundThread)
  Uint8List sign(String identifier, String? iosService, Uint8List data);
}

/// Kotlin refuses StrongBox for X25519, so it is not a field.
class AndroidX25519KeyOptionsMessage {
  AndroidX25519KeyOptionsMessage({
    this.unlockedDeviceRequired,
    this.userAuthenticationValiditySeconds,
  });

  bool? unlockedDeviceRequired;
  int? userAuthenticationValiditySeconds;
}

/// Swift has no setting that iOS needs from the app, so there is no iOS message.
class X25519KeyOptionsMessage {
  X25519KeyOptionsMessage({required this.android});

  AndroidX25519KeyOptionsMessage android;
}

@HostApi()
abstract class X25519HardwareKeyHostApi {
  @TaskQueue(type: TaskQueueType.serialBackgroundThread)
  Uint8List generateKey(
      String identifier, String? iosService, X25519KeyOptionsMessage options);

  @TaskQueue(type: TaskQueueType.serialBackgroundThread)
  Uint8List getPublicKey(String identifier, String? iosService);

  @TaskQueue(type: TaskQueueType.serialBackgroundThread)
  Uint8List deriveAesKey(
    String identifier,
    String? iosService,
    Uint8List peerPublicKey,
    Uint8List info,
    Uint8List salt,
  );

  @TaskQueue(type: TaskQueueType.serialBackgroundThread)
  bool isKeyExist(String identifier, String? iosService);
}

/// The Dart class maps `hardwareLevel` to `strongBoxBacked`. `trustedEnvironment`
/// never reaches native code, because Kotlin cannot enforce it yet (D12). iOS
/// has no setting that the app can set, so there is no iOS message.
class AndroidEcdhKeyOptionsMessage {
  AndroidEcdhKeyOptionsMessage({
    required this.strongBoxBacked,
    this.unlockedDeviceRequired,
    this.userAuthenticationValiditySeconds,
  });

  bool strongBoxBacked;
  bool? unlockedDeviceRequired;
  int? userAuthenticationValiditySeconds;
}

class EcdhKeyOptionsMessage {
  EcdhKeyOptionsMessage({required this.android});

  AndroidEcdhKeyOptionsMessage android;
}

@HostApi()
abstract class EcdhHardwareKeyHostApi {
  @TaskQueue(type: TaskQueueType.serialBackgroundThread)
  Uint8List generateKey(String alias, EcdhKeyOptionsMessage options);

  @TaskQueue(type: TaskQueueType.serialBackgroundThread)
  Uint8List getPublicKey(String alias);

  @TaskQueue(type: TaskQueueType.serialBackgroundThread)
  Uint8List deriveAesKey(
    String alias,
    Uint8List peerPublicKey,
    Uint8List peerPoint,
    Uint8List info,
    Uint8List salt,
  );

  @TaskQueue(type: TaskQueueType.serialBackgroundThread)
  bool isKeyExist(String alias);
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

/// The Dart class maps `hardwareLevel` to `strongBoxBacked`. iOS has no setting
/// that the app can set, so there is no iOS message.
class AndroidEcdsaKeyOptionsMessage {
  AndroidEcdsaKeyOptionsMessage({
    required this.strongBoxBacked,
    this.unlockedDeviceRequired,
    this.userAuthenticationValiditySeconds,
  });

  bool strongBoxBacked;
  bool? unlockedDeviceRequired;
  int? userAuthenticationValiditySeconds;
}

class EcdsaKeyOptionsMessage {
  EcdsaKeyOptionsMessage({required this.android});

  AndroidEcdsaKeyOptionsMessage android;
}

@HostApi()
abstract class EcdsaHardwareKeyHostApi {
  @TaskQueue(type: TaskQueueType.serialBackgroundThread)
  Uint8List generateKey(String identifier, EcdsaKeyOptionsMessage options);

  @TaskQueue(type: TaskQueueType.serialBackgroundThread)
  Uint8List getPublicKey(String identifier);

  @TaskQueue(type: TaskQueueType.serialBackgroundThread)
  Uint8List sign(String identifier, Uint8List data);

  @TaskQueue(type: TaskQueueType.serialBackgroundThread)
  bool isKeyExist(String identifier);
}
