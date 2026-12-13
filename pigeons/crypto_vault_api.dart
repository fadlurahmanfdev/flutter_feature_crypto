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
enum AesModeMessage { gcm, cbc }

class AesKeyOptionsMessage {
  AesKeyOptionsMessage({
    required this.keySize,
    required this.mode,
    required this.strongBoxBacked,
    this.userAuthenticationValiditySeconds,
  });

  int keySize;
  AesModeMessage mode;
  bool strongBoxBacked;
  int? userAuthenticationValiditySeconds;
}

class EncryptedDataMessage {
  EncryptedDataMessage({required this.encryptedBytes, required this.ivBytes});

  Uint8List encryptedBytes;
  Uint8List ivBytes;
}

@HostApi()
abstract class AesKeyStoreHostApi {
  @TaskQueue(type: TaskQueueType.serialBackgroundThread)
  void generateKey(String alias, AesKeyOptionsMessage options);

  @TaskQueue(type: TaskQueueType.serialBackgroundThread)
  EncryptedDataMessage encrypt(
    String alias,
    Uint8List plainText,
    AesModeMessage mode,
  );

  @TaskQueue(type: TaskQueueType.serialBackgroundThread)
  Uint8List decrypt(
    String alias,
    Uint8List encrypted,
    Uint8List iv,
    AesModeMessage mode,
  );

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
