import 'dart:typed_data';

import 'package:crypto_vault/src/common/crypto_vault_key_pair.dart';
import 'package:crypto_vault/src/api/signing/crypto_vault_rsa_pss.dart';
import 'package:crypto_vault/src/internal/crypto_vault_rsa_common.dart';
import 'package:flutter/foundation.dart' show compute;
import 'package:pointycastle/export.dart';

class CryptoVaultRsaPssDefault implements CryptoVaultRsaPss {
  @override
  Future<CryptoVaultKeyPair> generateKey({int keySize = 2048}) =>
      generateRsaKeyPair(keySize);

  @override
  Future<Uint8List> sign({
    required Uint8List privateKey,
    required Uint8List data,
  }) =>
      compute(_sign, (privateKey, data));

  @override
  Future<bool> verify({
    required Uint8List publicKey,
    required Uint8List data,
    required Uint8List signature,
  }) async =>
      rsaPssVerify(publicKey, data, signature);
}

Uint8List _sign((Uint8List, Uint8List) args) {
  final (privateKey, data) = args;
  final key = rsaPrivateKey(privateKey);
  return rsaRun(
    'sign',
    () => rsaPssSigner(true, PrivateKeyParameter<RSAPrivateKey>(key))
        .generateSignature(data)
        .bytes,
  );
}
