import 'dart:math';
import 'dart:typed_data';

import 'package:crypto_vault/src/common/crypto_vault_key_pair.dart';
import 'package:crypto_vault/src/core/crypto_vault_error_code.dart';
import 'package:crypto_vault/src/core/crypto_vault_exception.dart';
import 'package:crypto_vault/src/internal/crypto_vault_rsa_key_codec.dart';
import 'package:flutter/foundation.dart' show compute;
import 'package:pointycastle/export.dart';

const _keySizes = [2048, 3072, 4096];

Future<CryptoVaultKeyPair> generateRsaKeyPair(int keySize) async {
  if (!_keySizes.contains(keySize)) {
    throw CryptoVaultException(
      code: CryptoVaultErrorCode.invalidKeySize,
      message: 'RSA key size must be one of $_keySizes, but was $keySize',
    );
  }
  // Slow, so it runs on another isolate. compute() needs a top level function.
  return compute(_generateKey, keySize);
}

CryptoVaultKeyPair _generateKey(int keySize) {
  return rsaRun('generate a key pair', () {
    final generator = RSAKeyGenerator()
      ..init(
        ParametersWithRandom(
          RSAKeyGeneratorParameters(BigInt.from(65537), keySize, 64),
          rsaSecureRandom(),
        ),
      );
    final pair = generator.generateKeyPair();
    return CryptoVaultKeyPair(
      publicKeyBytes: CryptoVaultRsaKeyCodec.encodePublicKey(pair.publicKey),
      privateKeyBytes: CryptoVaultRsaKeyCodec.encodePrivateKey(pair.privateKey),
    );
  });
}

SecureRandom rsaSecureRandom() {
  final random = Random.secure();
  final seed = Uint8List.fromList(
    List.generate(32, (_) => random.nextInt(256)),
  );
  return FortunaRandom()..seed(KeyParameter(seed));
}

int rsaLength(BigInt modulus) => (modulus.bitLength + 7) ~/ 8;

RSAPublicKey rsaPublicKey(Uint8List der) =>
    _parse('public', () => CryptoVaultRsaKeyCodec.decodePublicKey(der));

RSAPrivateKey rsaPrivateKey(Uint8List der) =>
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

T rsaRun<T>(String action, T Function() operation) {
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
