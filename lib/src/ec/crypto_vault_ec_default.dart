import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';

import 'package:crypto_vault/src/common/crypto_vault_hkdf.dart';
import 'package:crypto_vault/src/common/crypto_vault_key_pair.dart';
import 'package:crypto_vault/src/core/crypto_vault_error_code.dart';
import 'package:crypto_vault/src/core/crypto_vault_exception.dart';
import 'package:crypto_vault/src/ec/crypto_vault_ec.dart';
import 'package:crypto_vault/src/ec/crypto_vault_ec_key_codec.dart';
import 'package:cryptography/cryptography.dart' as cryptography
    show AesGcm, Mac, SecretBox, SecretBoxAuthenticationError, SecretKey;
import 'package:flutter/foundation.dart' show listEquals;
import 'package:pointycastle/export.dart';

/// Part of the ECIES format, the same as in the Android library.
final _eciesInfo = Uint8List.fromList(
  ascii.encode('CryptoVaultEC-AES-256-GCM'),
);

const _lengthBytes = 4;
const _ivLength = 12;
const _tagLength = 16;

class CryptoVaultEcDefault implements CryptoVaultEc {
  final _gcm = cryptography.AesGcm.with256bits();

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

  @override
  Future<Uint8List> encrypt({
    required Uint8List publicKey,
    required Uint8List plainText,
  }) async {
    _publicKey(publicKey);
    final ephemeral = await generateKey();
    final key = await deriveAesKey(
      privateKey: ephemeral.privateKeyBytes,
      peerPublicKey: publicKey,
      info: _eciesInfo,
    );
    final box = await _gcm.encrypt(
      plainText,
      secretKey: cryptography.SecretKey(key),
    );
    final ephemeralKey = ephemeral.publicKeyBytes;
    final length = ByteData(_lengthBytes)..setUint32(0, ephemeralKey.length);
    return Uint8List.fromList([
      ...length.buffer.asUint8List(),
      ...ephemeralKey,
      ...box.nonce,
      ...box.cipherText,
      ...box.mac.bytes,
    ]);
  }

  @override
  Future<Uint8List> decrypt({
    required Uint8List privateKey,
    required Uint8List encrypted,
  }) async {
    const overhead = _lengthBytes + _ivLength + _tagLength;
    final length = encrypted.length >= overhead
        ? ByteData.sublistView(encrypted, 0, _lengthBytes).getUint32(0)
        : 0;
    if (length == 0 || length > encrypted.length - overhead) {
      throw const CryptoVaultException(
        code: CryptoVaultErrorCode.invalidArgument,
        message: 'Not an ECIES payload',
      );
    }
    final ivStart = _lengthBytes + length;
    final key = await deriveAesKey(
      privateKey: privateKey,
      peerPublicKey: encrypted.sublist(_lengthBytes, ivStart),
      info: _eciesInfo,
    );
    final tagStart = encrypted.length - _tagLength;
    try {
      final plainText = await _gcm.decrypt(
        cryptography.SecretBox(
          encrypted.sublist(ivStart + _ivLength, tagStart),
          nonce: encrypted.sublist(ivStart, ivStart + _ivLength),
          mac: cryptography.Mac(encrypted.sublist(tagStart)),
        ),
        secretKey: cryptography.SecretKey(key),
      );
      return Uint8List.fromList(plainText);
    } on cryptography.SecretBoxAuthenticationError catch (_, stackTrace) {
      throw CryptoVaultException(
        code: CryptoVaultErrorCode.integrityCheckFailed,
        message: 'Failed to decrypt with EC: the data or key is wrong',
        trace: stackTrace.toString(),
      );
    }
  }

  @override
  Future<Uint8List> deriveAesKey({
    required Uint8List privateKey,
    required Uint8List peerPublicKey,
    required Uint8List info,
    Uint8List? salt,
  }) async {
    requireInfo(info);
    final ownKey = _privateKey(privateKey);
    final peerKey = _publicKey(peerPublicKey);
    final secret = _run('agree on a secret', () {
      final agreement = ECDHBasicAgreement()..init(ownKey);
      return CryptoVaultEcKeyCodec.toFixedBytes(
        agreement.calculateAgreement(peerKey),
      );
    });
    return hkdfSha256(inputKey: secret, info: info, salt: salt);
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
