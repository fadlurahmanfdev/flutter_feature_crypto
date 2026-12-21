import 'dart:convert';
import 'dart:typed_data';

import 'package:crypto_vault/src/common/crypto_vault_hkdf.dart';
import 'package:crypto_vault/src/common/crypto_vault_key_pair.dart';
import 'package:crypto_vault/src/core/crypto_vault_error_code.dart';
import 'package:crypto_vault/src/core/crypto_vault_exception.dart';
import 'package:crypto_vault/src/hpke/crypto_vault_hpke.dart';
import 'package:crypto_vault/src/hpke/crypto_vault_hpke_suite.dart';
import 'package:crypto_vault/src/platform/crypto_vault_platform_call.dart';
import 'package:crypto_vault/src/platform/messages.g.dart';
import 'package:crypto_vault/src/internal/crypto_vault_x25519_default.dart';
import 'package:cryptography/cryptography.dart'
    show
        AesGcm,
        KeyPairType,
        Mac,
        SecretBox,
        SecretBoxAuthenticationError,
        SecretKey,
        SimplePublicKey,
        X25519;

const _encapsulatedKeyLength = 32;
const _tagLength = 16;
const _nonceLength = 12;

/// "KEM" followed by DHKEM(X25519, HKDF-SHA256) = 0x0020.
final _kemSuiteId = Uint8List.fromList([...ascii.encode('KEM'), 0, 0x20]);

/// "HPKE" followed by the KEM, HKDF-SHA256 = 0x0001 and AES-256-GCM = 0x0002.
final _hpkeSuiteId = Uint8List.fromList(
  [...ascii.encode('HPKE'), 0, 0x20, 0, 0x01, 0, 0x02],
);

/// The raw X25519 secret that the hand-built key schedule below needs. It goes
/// with the key schedule when HPKE moves to the native libraries (Phase 6).
Future<Uint8List> _diffieHellman({
  required Uint8List privateKey,
  required Uint8List peerPublicKey,
}) async {
  if (privateKey.length != 32 || peerPublicKey.length != 32) {
    throw const CryptoVaultException(
      code: CryptoVaultErrorCode.invalidKey,
      message: 'X25519 keys must be 32 bytes',
    );
  }
  final algorithm = X25519();
  final secret = await algorithm.sharedSecretKey(
    keyPair: await algorithm.newKeyPairFromSeed(privateKey),
    remotePublicKey: SimplePublicKey(peerPublicKey, type: KeyPairType.x25519),
  );
  final bytes = Uint8List.fromList(await secret.extractBytes());
  // A low-order peer key forces an all-zero secret (RFC 7748, 6.1).
  if (bytes.every((byte) => byte == 0)) {
    throw const CryptoVaultException(
      code: CryptoVaultErrorCode.invalidKey,
      message: 'The peer public key is not safe to use',
    );
  }
  return bytes;
}

class CryptoVaultHpkeDefault implements CryptoVaultHpke {
  final HpkeXWingHostApi _api;
  final _x25519 = CryptoVaultX25519Default();

  /// Used by tests to get a fixed ephemeral key.
  final Future<CryptoVaultKeyPair> Function()? _ephemeralKey;

  CryptoVaultHpkeDefault({
    HpkeXWingHostApi? api,
    Future<CryptoVaultKeyPair> Function()? ephemeralKey,
  })  : _api = api ?? HpkeXWingHostApi(),
        _ephemeralKey = ephemeralKey;

  @override
  Future<bool> isSupported(CryptoVaultHpkeSuite suite) async {
    return switch (suite) {
      CryptoVaultHpkeSuite.x25519 => true,
      CryptoVaultHpkeSuite.xWing => await platformCall(_api.isSupported),
    };
  }

  @override
  Future<CryptoVaultKeyPair> generateKey({
    CryptoVaultHpkeSuite suite = CryptoVaultHpkeSuite.x25519,
  }) async {
    if (suite == CryptoVaultHpkeSuite.x25519) return _x25519.generateKey();

    final keyPair = await platformCall(_api.generateKey);
    return CryptoVaultKeyPair(
      publicKeyBytes: keyPair.publicKey,
      privateKeyBytes: keyPair.privateKey,
    );
  }

  @override
  Future<Uint8List> encrypt({
    required Uint8List recipientPublicKey,
    required Uint8List plainText,
    required Uint8List info,
    CryptoVaultHpkeSuite suite = CryptoVaultHpkeSuite.x25519,
  }) async {
    requireInfo(info);
    if (suite == CryptoVaultHpkeSuite.xWing) {
      return platformCall(
        () => _api.encrypt(recipientPublicKey, plainText, info),
      );
    }

    final ephemeral = await (_ephemeralKey?.call() ?? _x25519.generateKey());
    final dh = await _diffieHellman(
      privateKey: ephemeral.privateKeyBytes,
      peerPublicKey: recipientPublicKey,
    );
    final (key, nonce) = _keySchedule(
      dh: dh,
      encapsulatedKey: ephemeral.publicKeyBytes,
      recipientPublicKey: recipientPublicKey,
      info: info,
    );
    final box = await AesGcm.with256bits().encrypt(
      plainText,
      secretKey: SecretKey(key),
      nonce: nonce,
    );
    return Uint8List.fromList(
      [...ephemeral.publicKeyBytes, ...box.cipherText, ...box.mac.bytes],
    );
  }

  @override
  Future<Uint8List> decrypt({
    required CryptoVaultKeyPair recipientKeyPair,
    required Uint8List encrypted,
    required Uint8List info,
    CryptoVaultHpkeSuite suite = CryptoVaultHpkeSuite.x25519,
  }) async {
    requireInfo(info);
    if (suite == CryptoVaultHpkeSuite.xWing) {
      return platformCall(
        () => _api.decrypt(
          recipientKeyPair.privateKeyBytes,
          recipientKeyPair.publicKeyBytes,
          encrypted,
          info,
        ),
      );
    }

    if (encrypted.length < _encapsulatedKeyLength + _tagLength) {
      throw const CryptoVaultException(
        code: CryptoVaultErrorCode.integrityCheckFailed,
        message: 'Failed to decrypt with HPKE: the data is too short',
      );
    }
    final encapsulatedKey = encrypted.sublist(0, _encapsulatedKeyLength);
    final dh = await _diffieHellman(
      privateKey: recipientKeyPair.privateKeyBytes,
      peerPublicKey: encapsulatedKey,
    );
    final (key, nonce) = _keySchedule(
      dh: dh,
      encapsulatedKey: encapsulatedKey,
      recipientPublicKey: recipientKeyPair.publicKeyBytes,
      info: info,
    );
    final tagStart = encrypted.length - _tagLength;
    try {
      final plainText = await AesGcm.with256bits().decrypt(
        SecretBox(
          encrypted.sublist(_encapsulatedKeyLength, tagStart),
          nonce: nonce,
          mac: Mac(encrypted.sublist(tagStart)),
        ),
        secretKey: SecretKey(key),
      );
      return Uint8List.fromList(plainText);
    } on SecretBoxAuthenticationError catch (_, stackTrace) {
      throw CryptoVaultException(
        code: CryptoVaultErrorCode.integrityCheckFailed,
        message: 'Failed to decrypt with HPKE: the data, key or info is wrong',
        trace: stackTrace.toString(),
      );
    }
  }

  /// DHKEM's shared secret followed by the base mode key schedule, giving the
  /// AES key and the nonce of the only message (RFC 9180, sections 4.1 and 5.1).
  (Uint8List, Uint8List) _keySchedule({
    required Uint8List dh,
    required Uint8List encapsulatedKey,
    required Uint8List recipientPublicKey,
    required Uint8List info,
  }) {
    final empty = Uint8List(0);
    final sharedSecret = _expand(
      _kemSuiteId,
      _extract(_kemSuiteId, empty, 'eae_prk', dh),
      'shared_secret',
      [...encapsulatedKey, ...recipientPublicKey],
      32,
    );

    final context = [
      0, // base mode
      ..._extract(_hpkeSuiteId, empty, 'psk_id_hash', empty),
      ..._extract(_hpkeSuiteId, empty, 'info_hash', info),
    ];
    final secret = _extract(_hpkeSuiteId, sharedSecret, 'secret', empty);
    return (
      _expand(_hpkeSuiteId, secret, 'key', context, 32),
      _expand(_hpkeSuiteId, secret, 'base_nonce', context, _nonceLength),
    );
  }

  Uint8List _extract(
    Uint8List suiteId,
    Uint8List salt,
    String label,
    Uint8List inputKey,
  ) {
    return hkdfExtract(
      salt,
      Uint8List.fromList([
        ...ascii.encode('HPKE-v1'),
        ...suiteId,
        ...ascii.encode(label),
        ...inputKey,
      ]),
    );
  }

  Uint8List _expand(
    Uint8List suiteId,
    Uint8List pseudoRandomKey,
    String label,
    List<int> info,
    int length,
  ) {
    return hkdfExpand(
      pseudoRandomKey,
      Uint8List.fromList([
        0,
        length,
        ...ascii.encode('HPKE-v1'),
        ...suiteId,
        ...ascii.encode(label),
        ...info,
      ]),
      length,
    );
  }
}
