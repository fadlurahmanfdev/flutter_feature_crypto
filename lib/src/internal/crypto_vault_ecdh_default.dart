import 'dart:async';
import 'dart:math';
import 'dart:typed_data';

import 'package:crypto_vault/src/api/key_agreement/crypto_vault_ecdh.dart';
import 'package:crypto_vault/src/common/crypto_vault_key_pair.dart';
import 'package:crypto_vault/src/core/crypto_vault_error_code.dart';
import 'package:crypto_vault/src/core/crypto_vault_exception.dart';
import 'package:crypto_vault/src/internal/crypto_vault_ec_key_codec.dart';
import 'package:cryptography/cryptography.dart' as cryptography
    show Hkdf, Hmac, SecretKey;
import 'package:pointycastle/export.dart';

class CryptoVaultEcdhDefault implements CryptoVaultEcdh {
  static const _keyLength = 32;

  final _hkdf = cryptography.Hkdf(
    hmac: cryptography.Hmac.sha256(),
    outputLength: _keyLength,
  );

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
  Future<Uint8List> deriveAesKey({
    required Uint8List privateKey,
    required Uint8List peerPublicKey,
    required Uint8List info,
    required Uint8List salt,
  }) {
    return _run('derive a key', () async {
      final ownKey = _key(
        'private',
        () => CryptoVaultEcKeyCodec.decodePrivateKey(privateKey),
      );
      final peerKey = _key(
        'public',
        () => CryptoVaultEcKeyCodec.decodePublicKey(peerPublicKey),
      );
      final agreement = ECDHBasicAgreement()..init(ownKey);
      final secret = CryptoVaultEcKeyCodec.toFixedBytes(
        agreement.calculateAgreement(peerKey),
      );
      final key = await _hkdf.deriveKey(
        secretKey: cryptography.SecretKey(secret),
        nonce: salt,
        info: info,
      );
      return Uint8List.fromList(await key.extractBytes());
    });
  }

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

  Future<T> _run<T>(String action, FutureOr<T> Function() operation) async {
    try {
      return await operation();
    } on CryptoVaultException {
      rethrow;
    } catch (error, stackTrace) {
      throw CryptoVaultException(
        code: CryptoVaultErrorCode.unknown,
        message: 'Failed to $action with P-256: $error',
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
