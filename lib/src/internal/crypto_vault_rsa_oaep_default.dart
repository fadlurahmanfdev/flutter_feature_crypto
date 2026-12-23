import 'dart:typed_data';

import 'package:crypto_vault/src/common/crypto_vault_key_pair.dart';
import 'package:crypto_vault/src/core/crypto_vault_error_code.dart';
import 'package:crypto_vault/src/core/crypto_vault_exception.dart';
import 'package:crypto_vault/src/api/encryption/crypto_vault_rsa_oaep.dart';
import 'package:crypto_vault/src/internal/crypto_vault_rsa_common.dart';
import 'package:flutter/foundation.dart' show compute;
import 'package:pointycastle/export.dart';

const _hashLength = 32;

class CryptoVaultRsaOaepDefault implements CryptoVaultRsaOaep {
  @override
  Future<CryptoVaultKeyPair> generateKey({int keySize = 2048}) =>
      generateRsaKeyPair(keySize);

  @override
  Future<Uint8List> encrypt({
    required Uint8List publicKey,
    required Uint8List plainText,
  }) async {
    final key = rsaPublicKey(publicKey);
    final limit = rsaLength(key.modulus!) - 2 * _hashLength - 2;
    if (plainText.length > limit) {
      throw CryptoVaultException(
        code: CryptoVaultErrorCode.invalidArgument,
        message: 'RSA-OAEP can encrypt at most $limit bytes with this key, '
            'but got ${plainText.length}',
      );
    }
    return rsaRun(
      'encrypt',
      () => _cipher(true, PublicKeyParameter<RSAPublicKey>(key))
          .process(plainText),
    );
  }

  @override
  Future<Uint8List> decrypt({
    required Uint8List privateKey,
    required Uint8List encrypted,
  }) =>
      compute(_decrypt, (privateKey, encrypted));
}

Uint8List _decrypt((Uint8List, Uint8List) args) {
  final (privateKey, encrypted) = args;
  final key = rsaPrivateKey(privateKey);
  if (encrypted.length != rsaLength(key.modulus!)) {
    throw CryptoVaultException(
      code: CryptoVaultErrorCode.invalidArgument,
      message: 'RSA data must be ${rsaLength(key.modulus!)} bytes, '
          'but was ${encrypted.length}',
    );
  }
  return rsaRun(
    'decrypt',
    () => _cipher(false, PrivateKeyParameter<RSAPrivateKey>(key))
        .process(encrypted),
  );
}

AsymmetricBlockCipher _cipher(
  bool forEncryption,
  AsymmetricKeyParameter key,
) {
  final cipher = OAEPEncoding.withSHA256(RSAEngine())
    ..init(forEncryption, ParametersWithRandom(key, rsaSecureRandom()));
  // init() sets MGF1 to the OAEP hash; Android Keystore uses SHA-1.
  return cipher..mgf1Hash = SHA1Digest();
}
