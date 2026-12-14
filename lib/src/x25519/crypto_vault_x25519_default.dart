import 'dart:typed_data';

import 'package:cryptography/cryptography.dart';
import 'package:crypto_vault/src/common/crypto_vault_hkdf.dart';
import 'package:crypto_vault/src/common/crypto_vault_key_pair.dart';
import 'package:crypto_vault/src/core/crypto_vault_error_code.dart';
import 'package:crypto_vault/src/core/crypto_vault_exception.dart';
import 'package:crypto_vault/src/x25519/crypto_vault_x25519.dart';

class CryptoVaultX25519Default implements CryptoVaultX25519 {
  static const _keyLength = 32;

  final X25519 _algorithm = X25519();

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
  Future<Uint8List> generateSharedSecret({
    required Uint8List privateKey,
    required Uint8List peerPublicKey,
  }) {
    return _run('agree on a secret', () async {
      _requireKey(privateKey, 'private');
      _requireKey(peerPublicKey, 'public');
      final secret = await _algorithm.sharedSecretKey(
        keyPair: await _algorithm.newKeyPairFromSeed(privateKey),
        remotePublicKey: SimplePublicKey(
          peerPublicKey,
          type: KeyPairType.x25519,
        ),
      );
      final bytes = Uint8List.fromList(await secret.extractBytes());
      // A low-order peer key forces an all-zero secret (RFC 7748, 6.1).
      if (bytes.every((byte) => byte == 0)) {
        throw const CryptoVaultException(
          code: CryptoVaultErrorCode.invalidKey,
          message: 'The peer public key is not safe to use',
        );
      }
      return bytes;
    });
  }

  @override
  Future<Uint8List> deriveAesKey({
    required Uint8List privateKey,
    required Uint8List peerPublicKey,
    required Uint8List info,
    Uint8List? salt,
  }) async {
    requireInfo(info);
    final secret = await generateSharedSecret(
      privateKey: privateKey,
      peerPublicKey: peerPublicKey,
    );
    return hkdfSha256(inputKey: secret, info: info, salt: salt);
  }

  void _requireKey(Uint8List key, String kind) {
    if (key.length != _keyLength) {
      throw CryptoVaultException(
        code: CryptoVaultErrorCode.invalidKey,
        message: 'X25519 $kind key must be $_keyLength bytes, '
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
        message: 'Failed to $action with X25519: $error',
        trace: stackTrace.toString(),
      );
    }
  }
}
