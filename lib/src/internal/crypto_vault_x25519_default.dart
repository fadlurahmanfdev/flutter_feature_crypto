import 'dart:typed_data';

import 'package:crypto_vault/src/api/key_agreement/crypto_vault_x25519.dart';
import 'package:crypto_vault/src/common/crypto_vault_key_pair.dart';
import 'package:crypto_vault/src/core/crypto_vault_error_code.dart';
import 'package:crypto_vault/src/core/crypto_vault_exception.dart';
import 'package:cryptography/cryptography.dart' as cryptography
    show Hkdf, Hmac, KeyPairType, SecretKey, SimplePublicKey, X25519;

class CryptoVaultX25519Default implements CryptoVaultX25519 {
  static const _keyLength = 32;

  final _algorithm = cryptography.X25519();
  final _hkdf = cryptography.Hkdf(
    hmac: cryptography.Hmac.sha256(),
    outputLength: _keyLength,
  );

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
  Future<Uint8List> deriveAesKey({
    required Uint8List privateKey,
    required Uint8List peerPublicKey,
    required Uint8List info,
    required Uint8List salt,
  }) {
    return _run('derive a key', () async {
      _requireKey(privateKey, 'private');
      _requireKey(peerPublicKey, 'public');
      final secret = await _algorithm.sharedSecretKey(
        keyPair: await _algorithm.newKeyPairFromSeed(privateKey),
        remotePublicKey: cryptography.SimplePublicKey(
          peerPublicKey,
          type: cryptography.KeyPairType.x25519,
        ),
      );
      final bytes = await secret.extractBytes();
      // A small-order peer key forces an all-zero secret (RFC 7748, 6.1).
      var seen = 0;
      for (final byte in bytes) {
        seen |= byte;
      }
      if (seen == 0) {
        throw const CryptoVaultException(
          code: CryptoVaultErrorCode.invalidKey,
          message: 'The peer public key is not safe to use',
        );
      }
      final key = await _hkdf.deriveKey(
        secretKey: cryptography.SecretKey(bytes),
        nonce: salt,
        info: info,
      );
      return Uint8List.fromList(await key.extractBytes());
    });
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
