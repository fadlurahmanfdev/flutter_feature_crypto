import 'dart:typed_data';

import 'package:crypto_vault/crypto_vault.dart';
import 'package:example/domain/contract/ed25519_contract.dart';
import 'package:example/domain/recipient/ed25519_recipient.dart';

/// The order of steps of the signer side for one login flow: generate a key,
/// enroll its public key, answer a challenge, rotate, delete.
///
/// The same order works for a software key and for a key kept by the platform,
/// so the two constructors only differ in where the key lives.
class Ed25519Flow {
  /// The flow name that goes into the label of the signed message.
  static const flowName = 'login';

  final Ed25519Recipient recipient;
  final Future<Uint8List> Function(int keyId) _create;
  final Future<Uint8List> Function(int keyId, Uint8List message) _sign;
  final Future<void> Function(int keyId) _delete;
  final List<int> _keyIds = [];

  int _activeKeyId = 0;

  Ed25519Flow._(this.recipient, this._create, this._sign, this._delete);

  /// The app holds the seeds. A real app stores them wrapped by a key kept by
  /// the platform. The example keeps them in memory.
  factory Ed25519Flow.software(
    CryptoVaultEd25519 ed25519,
    Ed25519Recipient recipient,
  ) {
    final seeds = <int, Uint8List>{};
    return Ed25519Flow._(
      recipient,
      (keyId) async {
        final keyPair = await ed25519.generateKey();
        seeds[keyId] = keyPair.privateKeyBytes;
        return keyPair.publicKeyBytes;
      },
      (keyId, message) =>
          ed25519.sign(privateKey: seeds[keyId]!, data: message),
      (keyId) async => seeds.remove(keyId),
    );
  }

  /// The platform holds the key. One alias holds one key, so a rotation takes a
  /// new alias that carries the key ID.
  factory Ed25519Flow.hardwareKey(
    CryptoVaultEd25519HardwareKey hardwareKey,
    Ed25519Recipient recipient, {
    required String aliasPrefix,
  }) {
    String alias(int keyId) => '$aliasPrefix.$keyId';
    return Ed25519Flow._(
      recipient,
      (keyId) => hardwareKey.generateKey(alias(keyId)),
      (keyId, message) => hardwareKey.sign(alias: alias(keyId), data: message),
      (keyId) => hardwareKey.deleteKey(alias(keyId)),
    );
  }

  int get activeKeyId => _activeKeyId;

  /// Makes the next key and enrolls its public key. The recipient retires the
  /// old key, so a payload signed with it is refused from now on.
  Future<int> rotate() async {
    final next =
        _activeKeyId == 0 ? Ed25519Contract.firstKeyId : _activeKeyId + 1;
    recipient.enroll(next, await _create(next));
    _keyIds.add(next);
    _activeKeyId = next;
    return next;
  }

  /// Asks the recipient for a challenge, signs the message that binds it, and
  /// returns the payload. The content is signed only if it is within the limit.
  Future<Uint8List> signChallenge({
    required String identifier,
    required Uint8List content,
  }) async {
    Ed25519Contract.checkSize(content);
    final issued = recipient.issueChallenge(identifier);
    final signature = await _sign(
      _activeKeyId,
      Ed25519Contract.signedMessage(
        flow: flowName,
        keyId: _activeKeyId,
        identifier: identifier,
        challenge: issued.challenge,
        expiresAt: issued.expiresAt,
        content: content,
      ),
    );
    return Ed25519Contract.pack(keyId: _activeKeyId, signature: signature);
  }

  /// Deletes every key of this flow. Nothing they signed can be signed again.
  Future<void> deleteAll() async {
    for (final keyId in _keyIds) {
      await _delete(keyId);
    }
    _keyIds.clear();
  }
}
