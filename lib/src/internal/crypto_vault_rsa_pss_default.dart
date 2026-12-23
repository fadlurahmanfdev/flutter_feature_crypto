import 'dart:typed_data';

import 'package:crypto_vault/src/common/crypto_vault_key_pair.dart';
import 'package:crypto_vault/src/api/signing/crypto_vault_rsa_pss.dart';
import 'package:crypto_vault/src/internal/crypto_vault_rsa_common.dart';
import 'package:flutter/foundation.dart' show compute;
import 'package:pointycastle/export.dart';

const _saltLength = 32;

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
  }) async {
    final key = rsaPublicKey(publicKey);
    if (signature.length != rsaLength(key.modulus!)) return false;

    try {
      return _signer(false, PublicKeyParameter<RSAPublicKey>(key))
          .verifySignature(data, PSSSignature(signature));
    } on ArgumentError {
      // PointyCastle throws for some signatures that do not match.
      return false;
    }
  }
}

Uint8List _sign((Uint8List, Uint8List) args) {
  final (privateKey, data) = args;
  final key = rsaPrivateKey(privateKey);
  return rsaRun(
    'sign',
    () => _signer(true, PrivateKeyParameter<RSAPrivateKey>(key))
        .generateSignature(data)
        .bytes,
  );
}

PSSSigner _signer(bool forSigning, AsymmetricKeyParameter key) {
  return PSSSigner(RSAEngine(), SHA256Digest(), SHA256Digest())
    ..init(
      forSigning,
      ParametersWithSaltConfiguration(key, rsaSecureRandom(), _saltLength),
    );
}
