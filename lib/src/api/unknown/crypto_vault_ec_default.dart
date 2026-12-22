import 'dart:math';
import 'dart:typed_data';

import 'package:crypto_vault/src/common/crypto_vault_key_pair.dart';
import 'package:crypto_vault/src/core/crypto_vault_error_code.dart';
import 'package:crypto_vault/src/core/crypto_vault_exception.dart';
import 'package:crypto_vault/src/api/unknown/crypto_vault_ec.dart';
import 'package:crypto_vault/src/api/unknown/crypto_vault_ec_key_codec.dart';
import 'package:flutter/foundation.dart' show listEquals;
import 'package:pointycastle/export.dart';

class CryptoVaultEcDefault implements CryptoVaultEc {
  @override
  Future<CryptoVaultKeyPair> generateKey() async {
    return _run('generate a key pair', () {
      final generator = ECKeyGenerator()
        ..init(
          ParametersWithRandom(
            ECKeyGeneratorParameters(CryptoVaultEcKeyCodec.domain),
            _secureRandom(),
          ),
        );
      final pair = generator.generateKeyPair();
      return CryptoVaultKeyPair(
        publicKeyBytes: CryptoVaultEcKeyCodec.encodePublicKey(pair.publicKey),
        privateKeyBytes: CryptoVaultEcKeyCodec.encodePrivateKey(
          pair.privateKey,
        ),
      );
    });
  }

  @override
  Future<Uint8List> sign({
    required Uint8List privateKey,
    required Uint8List data,
  }) async {
    final key = _privateKey(privateKey);
    return _run('sign', () {
      final signer = _signer()..init(true, PrivateKeyParameter(key));
      return CryptoVaultEcKeyCodec.encodeSignature(
        signer.generateSignature(data) as ECSignature,
      );
    });
  }

  @override
  Future<bool> verify({
    required Uint8List publicKey,
    required Uint8List data,
    required Uint8List signature,
  }) async {
    final key = _publicKey(publicKey);
    final ECSignature decoded;
    try {
      decoded = CryptoVaultEcKeyCodec.decodeSignature(signature);
      // Only the exact DER encoding is accepted, as on Android.
      if (!listEquals(
        CryptoVaultEcKeyCodec.encodeSignature(decoded),
        signature,
      )) {
        return false;
      }
    } catch (_) {
      return false;
    }
    return _run('verify', () {
      final signer = _signer()..init(false, PublicKeyParameter(key));
      return signer.verifySignature(data, decoded);
    });
  }

  /// Deterministic ECDSA (RFC 6979), so no random number can weaken a signature.
  ECDSASigner _signer() =>
      ECDSASigner(SHA256Digest(), HMac(SHA256Digest(), 64));

  ECPublicKey _publicKey(Uint8List der) =>
      _key('public', () => CryptoVaultEcKeyCodec.decodePublicKey(der));

  ECPrivateKey _privateKey(Uint8List der) =>
      _key('private', () => CryptoVaultEcKeyCodec.decodePrivateKey(der));

  T _key<T>(String kind, T Function() decode) {
    try {
      return decode();
    } catch (error, stackTrace) {
      throw CryptoVaultException(
        code: CryptoVaultErrorCode.invalidKey,
        message: 'Not a P-256 $kind key: $error',
        trace: stackTrace.toString(),
      );
    }
  }

  T _run<T>(String action, T Function() operation) {
    try {
      return operation();
    } on CryptoVaultException {
      rethrow;
    } catch (error, stackTrace) {
      throw CryptoVaultException(
        code: CryptoVaultErrorCode.unknown,
        message: 'Failed to $action with EC: $error',
        trace: stackTrace.toString(),
      );
    }
  }
}

SecureRandom _secureRandom() {
  final random = Random.secure();
  final seed = Uint8List.fromList(
    List.generate(32, (_) => random.nextInt(256)),
  );
  return FortunaRandom()..seed(KeyParameter(seed));
}
