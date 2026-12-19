import 'dart:math';
import 'dart:typed_data';

import 'package:crypto_vault/src/aes/crypto_vault_aes.dart';
import 'package:crypto_vault/src/core/crypto_vault_error_code.dart';
import 'package:crypto_vault/src/core/crypto_vault_exception.dart';
import 'package:cryptography/cryptography.dart';
import 'package:meta/meta.dart';

class CryptoVaultAesDefault implements CryptoVaultAes {
  static const _version = 1;
  static const _keyLength = 32;
  static const _nonceLength = 12;
  static const _tagLength = 16;
  static const _overhead = 1 + _nonceLength + _tagLength;
  static const _maxPlainTextLength = 16 * 1024 * 1024;
  static const _openFailed = 'Failed to decrypt with AES';

  final Random _random = Random.secure();
  final AesGcm _gcm = AesGcm.with256bits();

  @override
  Uint8List generateKey() => Uint8List.fromList(
        List.generate(_keyLength, (_) => _random.nextInt(256)),
      );

  @override
  Future<Uint8List> encrypt({
    required Uint8List key,
    required Uint8List plainText,
    required Uint8List aad,
  }) =>
      _seal(key: key, plainText: plainText, aad: aad);

  /// Same as [encrypt] with a fixed nonce, to check known test vectors.
  /// Never call it from production code.
  @visibleForTesting
  Future<Uint8List> encryptWithNonce({
    required Uint8List key,
    required Uint8List plainText,
    required Uint8List aad,
    required Uint8List nonce,
  }) =>
      _seal(key: key, plainText: plainText, aad: aad, nonce: nonce);

  @override
  Future<Uint8List> decrypt({
    required Uint8List key,
    required Uint8List payload,
    required Uint8List aad,
  }) async {
    _checkKey(key);
    _checkAad(aad);
    try {
      if (payload.length < _overhead ||
          payload.length > _overhead + _maxPlainTextLength ||
          payload[0] != _version) {
        throw const FormatException();
      }
      final tagStart = payload.length - _tagLength;
      final plainText = await _gcm.decrypt(
        SecretBox(
          payload.sublist(1 + _nonceLength, tagStart),
          nonce: payload.sublist(1, 1 + _nonceLength),
          mac: Mac(payload.sublist(tagStart)),
        ),
        secretKey: SecretKey(key),
        aad: aad,
      );
      return Uint8List.fromList(plainText);
    } catch (_) {
      // The cause is dropped on purpose: it would tell which check failed.
      throw const CryptoVaultException(
        code: CryptoVaultErrorCode.integrityCheckFailed,
        message: _openFailed,
      );
    }
  }

  Future<Uint8List> _seal({
    required Uint8List key,
    required Uint8List plainText,
    required Uint8List aad,
    Uint8List? nonce,
  }) async {
    _checkKey(key);
    _checkAad(aad);
    if (plainText.length > _maxPlainTextLength) {
      throw CryptoVaultException(
        code: CryptoVaultErrorCode.invalidArgument,
        message: 'Plain text is ${plainText.length} bytes, but one message '
            'can hold at most $_maxPlainTextLength. Split the data into chunks.',
      );
    }
    try {
      final box = await _gcm.encrypt(
        plainText,
        secretKey: SecretKey(key),
        nonce: nonce,
        aad: aad,
      );
      return Uint8List.fromList(
        [_version, ...box.nonce, ...box.cipherText, ...box.mac.bytes],
      );
    } catch (error, stackTrace) {
      throw CryptoVaultException(
        code: CryptoVaultErrorCode.unknown,
        message: 'Failed to encrypt with AES: $error',
        trace: stackTrace.toString(),
      );
    }
  }

  void _checkKey(Uint8List key) {
    if (key.length != _keyLength) {
      throw CryptoVaultException(
        code: CryptoVaultErrorCode.invalidKey,
        message: 'AES key must be $_keyLength bytes, but was ${key.length}',
      );
    }
  }

  void _checkAad(Uint8List aad) {
    if (aad.isEmpty) {
      throw const CryptoVaultException(
        code: CryptoVaultErrorCode.invalidArgument,
        message: 'aad is required and must not be empty',
      );
    }
  }
}
