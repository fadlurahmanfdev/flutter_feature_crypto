import 'dart:convert';
import 'dart:typed_data';

import 'package:crypto_vault/crypto_vault.dart';
import 'package:example/domain/contract/ecdh_contract.dart';
import 'package:example/domain/recipient/ecdh_recipient.dart';

/// What the sender sends, and what it keeps to open the reply.
class EcdhRequest {
  final String identifier;
  final Uint8List senderPublicKey;
  final Uint8List signature;
  final Uint8List payload;

  final Uint8List _privateKey;
  final EcdhChallenge _challenge;
  final String _flow;

  EcdhRequest._(
    this.identifier,
    this.senderPublicKey,
    this.signature,
    this.payload,
    this._privateKey,
    this._challenge,
    this._flow,
  );
}

/// The order of steps of the sender for one exchange (one-shot, with a
/// challenge): get a challenge and the recipient key, make a new key pair, sign
/// the transcript, agree and derive the key of the first direction, seal the
/// message, send, then derive the key of the other direction and open the reply.
///
/// The sender key pair is new for every exchange and is dropped after it. The
/// same order works for every curve and for every kind of recipient key.
class EcdhFlow {
  /// The flow name that goes into every label.
  static const flowName = 'session';

  final EcdhRecipient recipient;
  final EcdhSuite suite;
  final Future<CryptoVaultKeyPair> Function() generateKey;
  final Future<Uint8List> Function(
    Uint8List privateKey,
    Uint8List peerPublicKey,
    Uint8List info,
    Uint8List salt,
  ) _derive;

  final CryptoVaultEd25519 _ed25519 = CryptoVaultEd25519();
  final CryptoVaultAes _aes = CryptoVaultAes();
  final Map<String, CryptoVaultKeyPair> _signingKeys = {};

  EcdhFlow._(this.recipient, this.suite, this.generateKey, this._derive);

  factory EcdhFlow.x25519(EcdhRecipient recipient) {
    final x25519 = CryptoVaultX25519();
    return EcdhFlow._(
      recipient,
      EcdhSuite.x25519,
      x25519.generateKey,
      (privateKey, peer, info, salt) => x25519.deriveAesKey(
        privateKey: privateKey,
        peerPublicKey: peer,
        info: info,
        salt: salt,
      ),
    );
  }

  factory EcdhFlow.p256(EcdhRecipient recipient) {
    final p256 = CryptoVaultP256();
    return EcdhFlow._(
      recipient,
      EcdhSuite.p256,
      p256.generateKey,
      (privateKey, peer, info, salt) => p256.deriveAesKey(
        privateKey: privateKey,
        peerPublicKey: peer,
        info: info,
        salt: salt,
      ),
    );
  }

  /// Makes a signing key for [identifier] and registers its public key with the
  /// recipient. A signing key and an agreement key are never the same key.
  Future<void> register(String identifier) async {
    final pair = await _ed25519.generateKey();
    _signingKeys[identifier] = pair;
    recipient.registerSender(identifier, pair.publicKeyBytes);
  }

  /// Gets a challenge, then builds the request. [flow] is the label the sender
  /// uses. It matches the recipient only when both use [flowName].
  Future<EcdhRequest> start({
    required String identifier,
    required String message,
    String flow = flowName,
  }) async {
    final challenge = await recipient.issueChallenge(identifier);
    final pair = await generateKey();
    final signingKey = _signingKeys[identifier] ??
        // An identifier that was never registered still gets a key, so the
        // recipient refuses it at the signature.
        await _ed25519.generateKey();

    final signature = await _ed25519.sign(
      privateKey: signingKey.privateKeyBytes,
      data: EcdhContract.transcript(
        flow: flow,
        suite: suite,
        senderPublicKey: pair.publicKeyBytes,
        recipientPublicKey: challenge.recipientPublicKey,
        identifier: identifier,
        challenge: challenge.challenge,
        expiresAt: challenge.expiresAt,
      ),
    );
    final info = _info(
      flow,
      pair.publicKeyBytes,
      challenge,
      identifier,
      EcdhContract.senderToRecipient,
    );
    final key = await _derive(
      pair.privateKeyBytes,
      challenge.recipientPublicKey,
      info,
      EcdhContract.salt(flow),
    );
    final payload = await _aes.encrypt(
      key: key,
      plainText: Uint8List.fromList(utf8.encode(message)),
      aad: info,
    );
    return EcdhRequest._(
      identifier,
      pair.publicKeyBytes,
      signature,
      payload,
      pair.privateKeyBytes,
      challenge,
      flow,
    );
  }

  /// Sends the request to the recipient. The recipient returns the sealed reply.
  Future<({String message, Uint8List reply})> submit(EcdhRequest request) =>
      recipient.accept(
        flow: flowName,
        identifier: request.identifier,
        senderPublicKey: request.senderPublicKey,
        signature: request.signature,
        payload: request.payload,
      );

  /// Derives the key of the other direction and opens the reply. A reply opens
  /// only under [EcdhContract.recipientToSender].
  Future<String> open(
    EcdhRequest request,
    Uint8List reply, {
    String purpose = EcdhContract.recipientToSender,
  }) async {
    final info = _info(
      request._flow,
      request.senderPublicKey,
      request._challenge,
      request.identifier,
      purpose,
    );
    final key = await _derive(
      request._privateKey,
      request._challenge.recipientPublicKey,
      info,
      EcdhContract.salt(request._flow),
    );
    return utf8.decode(await _aes.decrypt(key: key, payload: reply, aad: info));
  }

  Uint8List _info(
    String flow,
    Uint8List senderPublicKey,
    EcdhChallenge challenge,
    String identifier,
    String purpose,
  ) =>
      EcdhContract.info(
        flow: flow,
        suite: suite,
        senderPublicKey: senderPublicKey,
        recipientPublicKey: challenge.recipientPublicKey,
        identifier: identifier,
        challenge: challenge.challenge,
        purpose: purpose,
      );
}
