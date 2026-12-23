import 'dart:typed_data';

import 'package:crypto_vault/src/common/crypto_vault_key_pair.dart';
import 'package:crypto_vault/src/core/crypto_vault_error_code.dart';
import 'package:crypto_vault/src/core/crypto_vault_exception.dart';
import 'package:crypto_vault/src/api/encryption/crypto_vault_rsa_oaep.dart';
import 'package:crypto_vault/src/internal/crypto_vault_rsa_common.dart';
import 'package:flutter/foundation.dart' show compute;
import 'package:pointycastle/export.dart';

class CryptoVaultRsaOaepDefault implements CryptoVaultRsaOaep {
  @override
  Future<CryptoVaultKeyPair> generateKey({int keySize = 2048}) =>
      generateRsaKeyPair(keySize);

  @override
  Future<Uint8List> encrypt({
    required Uint8List publicKey,
    required Uint8List plainText,
  }) async =>
      rsaOaepEncrypt(publicKey, plainText);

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
    () => rsaOaepCipher(false, PrivateKeyParameter<RSAPrivateKey>(key))
        .process(encrypted),
  );
}
