import 'dart:typed_data';

import 'package:cryptography/cryptography.dart';
import 'package:crypto_vault/src/common/crypto_vault_key_pair.dart';
import 'package:crypto_vault/src/core/crypto_vault_error_code.dart';
import 'package:crypto_vault/src/core/crypto_vault_exception.dart';
import 'package:crypto_vault/src/ed25519/crypto_vault_ed25519.dart';

class CryptoVaultEd25519Default implements CryptoVaultEd25519 {
  static const _keyLength = 32;
  static const _signatureLength = 64;

  final Ed25519 _algorithm = Ed25519();

  @override
  Future<CryptoVaultKeyPair> generateKey() {
    return _run('generate a key pair', () async {
      final keyPair = await _algorithm.newKeyPair();
      final publicKey = await keyPair.extractPublicKey();
      return CryptoVaultKeyPair(
        publicKeyBytes: Uint8List.fromList(publicKey.bytes),
        privateKeyBytes: Uint8List.fromList(
          await keyPair.extractPrivateKeyBytes(),
        ),
      );
    });
  }

  @override
  Future<Uint8List> sign({
    required Uint8List privateKey,
    required Uint8List data,
  }) {
    return _run('sign', () async {
      _requireKey(privateKey, 'private');
      final keyPair = await _algorithm.newKeyPairFromSeed(privateKey);
      final signature = await _algorithm.sign(data, keyPair: keyPair);
      return Uint8List.fromList(signature.bytes);
    });
  }

  @override
  Future<bool> verify({
    required Uint8List publicKey,
    required Uint8List data,
    required Uint8List signature,
  }) {
    return _run('verify', () async {
      _requireKey(publicKey, 'public');
      if (signature.length != _signatureLength) return false;
      return _algorithm.verify(
        data,
        signature: Signature(
          signature,
          publicKey: SimplePublicKey(publicKey, type: KeyPairType.ed25519),
        ),
      );
    });
  }

  void _requireKey(Uint8List key, String kind) {
    if (key.length != _keyLength) {
      throw CryptoVaultException(
        code: CryptoVaultErrorCode.invalidKey,
        message: 'Ed25519 $kind key must be $_keyLength bytes, '
            'but was ${key.length}',
      );
    }
  }

  Future<T> _run<T>(String action, Future<T> Function() operation) async {
    try {
      return await operation();
    } on CryptoVaultException {
      rethrow;
    } catch (error, stackTrace) {
      throw CryptoVaultException(
        code: CryptoVaultErrorCode.unknown,
        message: 'Failed to $action with Ed25519: $error',
        trace: stackTrace.toString(),
      );
    }
  }
}
