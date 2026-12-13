import 'dart:math';
import 'dart:typed_data';

import 'package:cryptography/cryptography.dart';
import 'package:crypto_vault/src/aes/crypto_vault_aes.dart';
import 'package:crypto_vault/src/aes/crypto_vault_encrypted_data.dart';
import 'package:crypto_vault/src/aes/crypto_vault_aes_mode.dart';
import 'package:crypto_vault/src/core/crypto_vault_error_code.dart';
import 'package:crypto_vault/src/core/crypto_vault_exception.dart';

class CryptoVaultAesDefault implements CryptoVaultAes {
  static const _gcmIvLength = 12;
  static const _gcmTagLength = 16;
  static const _blockLength = 16;

  final Random _random = Random.secure();

  @override
  Uint8List generateKey({int keySize = 256}) {
    if (keySize != 128 && keySize != 256) {
      throw CryptoVaultException(
        code: CryptoVaultErrorCode.invalidKeySize,
        message: 'AES key size must be 128 or 256, but was $keySize',
      );
    }
    return Uint8List.fromList(
      List.generate(keySize ~/ 8, (_) => _random.nextInt(256)),
    );
  }

  @override
  Future<CryptoVaultEncryptedData> encrypt({
    required Uint8List key,
    required Uint8List plainText,
    CryptoVaultAesMode mode = CryptoVaultAesMode.gcm,
  }) {
    return _run('encrypt', () async {
      final box = await _cipher(key, mode).encrypt(
        plainText,
        secretKey: SecretKey(key),
      );
      return CryptoVaultEncryptedData(
        // The MAC is empty in CBC mode.
        encryptedBytes: Uint8List.fromList(
          [...box.cipherText, ...box.mac.bytes],
        ),
        ivBytes: Uint8List.fromList(box.nonce),
      );
    });
  }

  @override
  Future<Uint8List> decrypt({
    required Uint8List key,
    required Uint8List encrypted,
    required Uint8List iv,
    CryptoVaultAesMode mode = CryptoVaultAesMode.gcm,
  }) {
    return _run('decrypt', () async {
      final cipher = _cipher(key, mode);
      final isGcm = mode == CryptoVaultAesMode.gcm;

      if (iv.length != (isGcm ? _gcmIvLength : _blockLength)) {
        throw _malformed('Wrong IV length for ${mode.name}: ${iv.length}');
      }
      if (isGcm && encrypted.length < _gcmTagLength) {
        throw _malformed('GCM data is shorter than its authentication tag');
      }
      if (!isGcm &&
          (encrypted.isEmpty || encrypted.length % _blockLength != 0)) {
        throw _malformed('CBC data is not a multiple of $_blockLength bytes');
      }

      final tagStart =
          isGcm ? encrypted.length - _gcmTagLength : encrypted.length;
      final plainText = await cipher.decrypt(
        SecretBox(
          encrypted.sublist(0, tagStart),
          nonce: iv,
          mac: isGcm ? Mac(encrypted.sublist(tagStart)) : Mac.empty,
        ),
        secretKey: SecretKey(key),
      );
      return Uint8List.fromList(plainText);
    });
  }

  Cipher _cipher(Uint8List key, CryptoVaultAesMode mode) {
    if (key.length != 16 && key.length != 32) {
      throw CryptoVaultException(
        code: CryptoVaultErrorCode.invalidKey,
        message: 'AES key must be 16 or 32 bytes, but was ${key.length}',
      );
    }
    final is128 = key.length == 16;
    return switch (mode) {
      CryptoVaultAesMode.gcm =>
        is128 ? AesGcm.with128bits() : AesGcm.with256bits(),
      CryptoVaultAesMode.cbc => is128
          ? AesCbc.with128bits(macAlgorithm: MacAlgorithm.empty)
          : AesCbc.with256bits(macAlgorithm: MacAlgorithm.empty),
    };
  }

  CryptoVaultException _malformed(String message) => CryptoVaultException(
        code: CryptoVaultErrorCode.invalidArgument,
        message: message,
      );

  Future<T> _run<T>(String action, Future<T> Function() operation) async {
    try {
      return await operation();
    } on CryptoVaultException {
      rethrow;
    } on SecretBoxAuthenticationError catch (_, stackTrace) {
      throw CryptoVaultException(
        code: CryptoVaultErrorCode.integrityCheckFailed,
        message: 'Failed to $action with AES: the data or key is wrong',
        trace: stackTrace.toString(),
      );
    } catch (error, stackTrace) {
      throw CryptoVaultException(
        code: CryptoVaultErrorCode.unknown,
        message: 'Failed to $action with AES: $error',
        trace: stackTrace.toString(),
      );
    }
  }
}
