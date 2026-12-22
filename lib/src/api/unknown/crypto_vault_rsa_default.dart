import 'dart:math';
import 'dart:typed_data';

import 'package:crypto_vault/src/common/crypto_vault_key_pair.dart';
import 'package:crypto_vault/src/core/crypto_vault_error_code.dart';
import 'package:crypto_vault/src/core/crypto_vault_exception.dart';
import 'package:crypto_vault/src/api/unknown/crypto_vault_rsa.dart';
import 'package:crypto_vault/src/api/unknown/crypto_vault_rsa_encryption_padding.dart';
import 'package:crypto_vault/src/api/unknown/crypto_vault_rsa_key_codec.dart';
import 'package:crypto_vault/src/api/unknown/crypto_vault_rsa_signature_padding.dart';
import 'package:flutter/foundation.dart' show compute;
import 'package:pointycastle/export.dart';

const _keySizes = [2048, 3072, 4096];
const _hashLength = 32;

/// DER object identifier of SHA-256, as PointyCastle expects it.
const _sha256Oid = '0609608648016503040201';

class CryptoVaultRsaDefault implements CryptoVaultRsa {
  // Key generation and private key operations are slow, so they are sent to
  // another isolate with compute(). The helpers are top level for that reason.

  @override
  Future<CryptoVaultKeyPair> generateKey({int keySize = 2048}) async {
    if (!_keySizes.contains(keySize)) {
      throw CryptoVaultException(
        code: CryptoVaultErrorCode.invalidKeySize,
        message: 'RSA key size must be one of $_keySizes, but was $keySize',
      );
    }
    return compute(_generateKey, keySize);
  }

  @override
  Future<Uint8List> encrypt({
    required Uint8List publicKey,
    required Uint8List plainText,
    CryptoVaultRsaEncryptionPadding padding =
        CryptoVaultRsaEncryptionPadding.oaepSha256,
  }) async {
    final key = _publicKey(publicKey);
    final limit = _length(key.modulus!) -
        switch (padding) {
          CryptoVaultRsaEncryptionPadding.oaepSha256 => 2 * _hashLength + 2,
          CryptoVaultRsaEncryptionPadding.pkcs1 => 11,
        };
    if (plainText.length > limit) {
      throw CryptoVaultException(
        code: CryptoVaultErrorCode.invalidArgument,
        message: 'RSA can encrypt at most $limit bytes with this key and '
            'padding, but got ${plainText.length}',
      );
    }
    return _run('encrypt', () {
      final cipher =
          _cipher(padding, true, PublicKeyParameter<RSAPublicKey>(key));
      return cipher.process(plainText);
    });
  }

  @override
  Future<Uint8List> decrypt({
    required Uint8List privateKey,
    required Uint8List encrypted,
    CryptoVaultRsaEncryptionPadding padding =
        CryptoVaultRsaEncryptionPadding.oaepSha256,
  }) {
    return compute(_decrypt, (privateKey, encrypted, padding));
  }

  @override
  Future<Uint8List> sign({
    required Uint8List privateKey,
    required Uint8List data,
    CryptoVaultRsaSignaturePadding padding = CryptoVaultRsaSignaturePadding.pss,
  }) {
    return compute(_sign, (privateKey, data, padding));
  }

  @override
  Future<bool> verify({
    required Uint8List publicKey,
    required Uint8List data,
    required Uint8List signature,
    CryptoVaultRsaSignaturePadding padding = CryptoVaultRsaSignaturePadding.pss,
  }) async {
    final key = _publicKey(publicKey);
    if (signature.length != _length(key.modulus!)) return false;

    try {
      final signer =
          _signer(padding, false, PublicKeyParameter<RSAPublicKey>(key));
      return signer.verifySignature(
        data,
        switch (padding) {
          CryptoVaultRsaSignaturePadding.pss => PSSSignature(signature),
          CryptoVaultRsaSignaturePadding.pkcs1 => RSASignature(signature),
        },
      );
    } on ArgumentError {
      // PointyCastle throws for some signatures that do not match.
      return false;
    }
  }
}

CryptoVaultKeyPair _generateKey(int keySize) {
  return _run('generate a key pair', () {
    final generator = RSAKeyGenerator()
      ..init(
        ParametersWithRandom(
          RSAKeyGeneratorParameters(BigInt.from(65537), keySize, 64),
          _secureRandom(),
        ),
      );
    final pair = generator.generateKeyPair();
    return CryptoVaultKeyPair(
      publicKeyBytes: CryptoVaultRsaKeyCodec.encodePublicKey(pair.publicKey),
      privateKeyBytes: CryptoVaultRsaKeyCodec.encodePrivateKey(pair.privateKey),
    );
  });
}

Uint8List _decrypt(
    (Uint8List, Uint8List, CryptoVaultRsaEncryptionPadding) args) {
  final (privateKey, encrypted, padding) = args;
  final key = _privateKey(privateKey);
  if (encrypted.length != _length(key.modulus!)) {
    throw CryptoVaultException(
      code: CryptoVaultErrorCode.invalidArgument,
      message: 'RSA data must be ${_length(key.modulus!)} bytes, '
          'but was ${encrypted.length}',
    );
  }
  return _run('decrypt', () {
    final cipher =
        _cipher(padding, false, PrivateKeyParameter<RSAPrivateKey>(key));
    return cipher.process(encrypted);
  });
}

Uint8List _sign((Uint8List, Uint8List, CryptoVaultRsaSignaturePadding) args) {
  final (privateKey, data, padding) = args;
  final key = _privateKey(privateKey);
  return _run('sign', () {
    final signer =
        _signer(padding, true, PrivateKeyParameter<RSAPrivateKey>(key));
    return switch (signer.generateSignature(data)) {
      final RSASignature signature => signature.bytes,
      final PSSSignature signature => signature.bytes,
      _ => throw StateError('Unexpected signature type'),
    };
  });
}

AsymmetricBlockCipher _cipher(
  CryptoVaultRsaEncryptionPadding padding,
  bool forEncryption,
  AsymmetricKeyParameter key,
) {
  final parameters = ParametersWithRandom(key, _secureRandom());
  switch (padding) {
    case CryptoVaultRsaEncryptionPadding.oaepSha256:
      final cipher = OAEPEncoding.withSHA256(RSAEngine())
        ..init(forEncryption, parameters);
      // init() sets MGF1 to the OAEP hash; Android Keystore uses SHA-1.
      return cipher..mgf1Hash = SHA1Digest();
    case CryptoVaultRsaEncryptionPadding.pkcs1:
      return PKCS1Encoding(RSAEngine())..init(forEncryption, parameters);
  }
}

Signer _signer(
  CryptoVaultRsaSignaturePadding padding,
  bool forSigning,
  AsymmetricKeyParameter key,
) {
  switch (padding) {
    case CryptoVaultRsaSignaturePadding.pss:
      return PSSSigner(RSAEngine(), SHA256Digest(), SHA256Digest())
        ..init(
          forSigning,
          ParametersWithSaltConfiguration(key, _secureRandom(), _hashLength),
        );
    case CryptoVaultRsaSignaturePadding.pkcs1:
      return RSASigner(SHA256Digest(), _sha256Oid)..init(forSigning, key);
  }
}

SecureRandom _secureRandom() {
  final random = Random.secure();
  final seed = Uint8List.fromList(
    List.generate(32, (_) => random.nextInt(256)),
  );
  return FortunaRandom()..seed(KeyParameter(seed));
}

int _length(BigInt modulus) => (modulus.bitLength + 7) ~/ 8;

RSAPublicKey _publicKey(Uint8List der) =>
    _parse('public', () => CryptoVaultRsaKeyCodec.decodePublicKey(der));

RSAPrivateKey _privateKey(Uint8List der) =>
    _parse('private', () => CryptoVaultRsaKeyCodec.decodePrivateKey(der));

T _parse<T>(String kind, T Function() decode) {
  try {
    return decode();
  } catch (error, stackTrace) {
    throw CryptoVaultException(
      code: CryptoVaultErrorCode.invalidKey,
      message: 'Not a valid RSA $kind key',
      trace: stackTrace.toString(),
    );
  }
}

T _run<T>(String action, T Function() operation) {
  try {
    return operation();
  } catch (error, stackTrace) {
    throw CryptoVaultException(
      code: CryptoVaultErrorCode.unknown,
      message: 'Failed to $action with RSA: $error',
      trace: stackTrace.toString(),
    );
  }
}
