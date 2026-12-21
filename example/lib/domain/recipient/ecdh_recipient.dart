import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';

import 'package:crypto_vault/crypto_vault.dart';
import 'package:example/domain/contract/ecdh_contract.dart';

/// The key pair of the recipient for one exchange. A software key is made for
/// the challenge and dropped after it. A key kept by the platform is the same
/// key every time, which gives no forward secrecy against its own compromise.
class EcdhRecipientKey {
  final Uint8List publicKey;
  final Future<Uint8List> Function(
    Uint8List peerPublicKey,
    Uint8List info,
    Uint8List salt,
  ) derive;

  const EcdhRecipientKey({required this.publicKey, required this.derive});
}

class EcdhChallenge {
  final Uint8List challenge;
  final DateTime expiresAt;
  final Uint8List recipientPublicKey;

  const EcdhChallenge({
    required this.challenge,
    required this.expiresAt,
    required this.recipientPublicKey,
  });
}

class _Pending {
  final Uint8List challenge;
  final DateTime expiresAt;
  final EcdhRecipientKey key;

  _Pending(this.challenge, this.expiresAt, this.key);
}

/// A stand-in for the server that agrees on keys. The plugin runs on the device,
/// so the example keeps the recipient in the app. A real recipient is a backend
/// with a database.
///
/// It holds a registry of signing keys (identifier to Ed25519 public key) and a
/// single-use challenge store. It trusts nothing in the request except the
/// sender public key, and it builds the transcript, the salt and every `info`
/// from its own state.
class EcdhRecipient {
  final EcdhSuite suite;
  final Future<EcdhRecipientKey> Function() _newKey;
  final DateTime Function() _now;
  final Random _random = Random.secure();
  final CryptoVaultEd25519 _ed25519 = CryptoVaultEd25519();
  final CryptoVaultAes _aes = CryptoVaultAes();
  final Map<String, Uint8List> _signingKeys = {};
  final Map<String, _Pending> _pending = {};

  EcdhRecipient({
    required this.suite,
    required Future<EcdhRecipientKey> Function() newKey,
    DateTime Function()? now,
  })  : _newKey = newKey,
        _now = now ?? DateTime.now;

  /// Registers the signing key of [identifier]. A real registry checks that the
  /// signer holds the private key before it accepts the key. The example skips
  /// that step.
  void registerSender(String identifier, Uint8List signingPublicKey) =>
      _signingKeys[identifier] = signingPublicKey;

  /// Issues a single-use challenge for [identifier] with the recipient key. A
  /// second challenge for the same identifier replaces the first.
  Future<EcdhChallenge> issueChallenge(String identifier) async {
    final key = await _newKey();
    final challenge = Uint8List.fromList(
      List.generate(EcdhContract.challengeLength, (_) => _random.nextInt(256)),
    );
    final expiresAt = _now().add(EcdhContract.challengeLifetime);
    _pending[identifier] = _Pending(challenge, expiresAt, key);
    return EcdhChallenge(
      challenge: challenge,
      expiresAt: expiresAt,
      recipientPublicKey: key.publicKey,
    );
  }

  /// Checks a request for one flow, opens the message and seals a reply. Any
  /// failure ends in the same error, so a caller cannot tell which check failed.
  ///
  /// Order: the challenge is consumed first, then expiry, then the signature on
  /// the transcript, then the agreement and the decryption. The message is used
  /// only after this returns.
  Future<({String message, Uint8List reply})> accept({
    required String flow,
    required String identifier,
    required Uint8List senderPublicKey,
    required Uint8List signature,
    required Uint8List payload,
  }) async {
    // Taken out first, so two requests cannot both pass.
    final pending = _pending.remove(identifier);
    try {
      final signingKey = _signingKeys[identifier];
      if (pending == null ||
          signingKey == null ||
          _now().isAfter(pending.expiresAt)) {
        throw StateError('refused');
      }
      final signed = await _ed25519.verify(
        publicKey: signingKey,
        data: EcdhContract.transcript(
          flow: flow,
          suite: suite,
          senderPublicKey: senderPublicKey,
          recipientPublicKey: pending.key.publicKey,
          identifier: identifier,
          challenge: pending.challenge,
          expiresAt: pending.expiresAt,
        ),
        signature: signature,
      );
      if (!signed) throw StateError('refused');

      Uint8List info(String purpose) => EcdhContract.info(
            flow: flow,
            suite: suite,
            senderPublicKey: senderPublicKey,
            recipientPublicKey: pending.key.publicKey,
            identifier: identifier,
            challenge: pending.challenge,
            purpose: purpose,
          );
      final salt = EcdhContract.salt(flow);
      final inboundInfo = info(EcdhContract.senderToRecipient);
      final inbound = await pending.key.derive(
        senderPublicKey,
        inboundInfo,
        salt,
      );
      final plainText = await _aes.decrypt(
        key: inbound,
        payload: payload,
        aad: inboundInfo,
      );

      final outboundInfo = info(EcdhContract.recipientToSender);
      final outbound = await pending.key.derive(
        senderPublicKey,
        outboundInfo,
        salt,
      );
      final reply = await _aes.encrypt(
        key: outbound,
        plainText: Uint8List.fromList(utf8.encode('received')),
        aad: outboundInfo,
      );
      return (message: utf8.decode(plainText), reply: reply);
    } catch (_) {
      throw const CryptoVaultException(
        code: CryptoVaultErrorCode.integrityCheckFailed,
        message: 'Failed to accept the request',
      );
    }
  }
}
