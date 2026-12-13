import 'dart:convert';

import 'package:cryptography/cryptography.dart';
import 'package:crypto_vault/src/ec/crypto_vault_ec.dart';
import 'package:crypto_vault/src/common/crypto_key.dart';
import 'package:crypto_vault/src/core/crypto_vault_error_code.dart';
import 'package:crypto_vault/src/core/crypto_vault_exception.dart';

class CryptoVaultEcDefault implements CryptoVaultEc {
  @override
  Future<CryptoKey> generateKeyPair({String? curve}) async {
    try {
      final algorithm = X25519();
      final keyPair = await algorithm.newKeyPair();
      return CryptoKey(
        privateKey: base64.encode(await keyPair.extractPrivateKeyBytes()),
        publicKey: base64.encode((await keyPair.extractPublicKey()).bytes),
      );
    } catch (error, stackTrace) {
      throw CryptoVaultException(
        code: CryptoVaultErrorCode.operationFailed,
        message: 'Failed to generate EC key pair. Cause: $error',
        trace: stackTrace.toString(),
      );
    }
  }

  @override
  Future<String> generateSharedSecret({
    required String encodedPrivateKey,
    required String peerEncodedPublicKey,
  }) async {
    try {
      final algorithm = X25519();
      final keyPair = await algorithm.newKeyPairFromSeed(
        base64.decode(encodedPrivateKey),
      );
      final secretKey = await algorithm.sharedSecretKey(
        keyPair: keyPair,
        remotePublicKey: SimplePublicKey(
          base64.decode(peerEncodedPublicKey),
          type: KeyPairType.x25519,
        ),
      );
      return base64.encode(await secretKey.extractBytes());
    } catch (error, stackTrace) {
      throw CryptoVaultException(
        code: CryptoVaultErrorCode.operationFailed,
        message: 'Failed to generate shared secret. Cause: $error',
        trace: stackTrace.toString(),
      );
    }
  }
}
