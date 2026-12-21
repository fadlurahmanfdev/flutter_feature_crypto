import 'dart:math';
import 'dart:typed_data';

import 'package:crypto_vault/crypto_vault.dart';
import 'package:example/domain/contract/hpke_contract.dart';

/// A stand-in for the server that receives sealed messages. The plugin runs on
/// the device, so the example keeps the recipient in the app. A real recipient is
/// a backend with a database.
///
/// It issues a single-use challenge together with a new key pair, and it trusts
/// nothing in the payload except the sealed bytes. It rebuilds `info` from its
/// own state. A pair opens one message and is dropped after it.
class HpkeRecipient {
  final CryptoVaultHpke _hpke = CryptoVaultHpke();
  final CryptoVaultHpkeSuite suite;
  final DateTime Function() _now;
  final Random _random = Random.secure();
  final Map<String, _Challenge> _challenges = {};

  HpkeRecipient({required this.suite, DateTime Function()? now})
      : _now = now ?? DateTime.now;

  /// Issues a challenge and a new key pair for [identifier]. A second challenge
  /// for the same identifier replaces the first, and its key pair is dropped.
  Future<({Uint8List publicKey, Uint8List challenge, DateTime expiresAt})>
      issueChallenge(String identifier) async {
    final challenge = Uint8List.fromList(
      List.generate(HpkeContract.challengeLength, (_) => _random.nextInt(256)),
    );
    final expiresAt = _now().add(HpkeContract.challengeLifetime);
    final pair = await _hpke.generateKey(suite: suite);
    await _challenges[identifier]?.keyPair.dispose();
    _challenges[identifier] = _Challenge(challenge, expiresAt, pair);
    return (
      publicKey: pair.publicKeyBytes,
      challenge: challenge,
      expiresAt: expiresAt,
    );
  }

  /// Opens a payload for one flow and returns the content. Any failure ends in
  /// the same error, so a caller cannot tell which check failed.
  ///
  /// Order: the challenge is consumed first, then the expiry, then the payload
  /// length and version, then the open with `info` rebuilt from this side's
  /// state. The key pair is dropped on every path. The content is used only after
  /// this returns.
  Future<Uint8List> receive({
    required String flow,
    required String identifier,
    required Uint8List payload,
  }) async {
    // The challenge is taken out first, so two requests cannot both pass.
    final challenge = _challenges.remove(identifier);
    try {
      final sealed = HpkeContract.unpack(
        payload,
        overhead: HpkeContract.overhead(suite),
      );
      if (challenge != null &&
          sealed != null &&
          !_now().isAfter(challenge.expiresAt)) {
        return await _hpke.decrypt(
          keyPair: challenge.keyPair,
          encrypted: sealed,
          info: HpkeContract.info(
            flow: flow,
            identifier: identifier,
            challenge: challenge.value,
            expiresAt: challenge.expiresAt,
          ),
        );
      }
    } on CryptoVaultException {
      // Falls through to the one error below.
    } finally {
      await challenge?.keyPair.dispose();
    }
    throw const CryptoVaultException(
      code: CryptoVaultErrorCode.integrityCheckFailed,
      message: 'Failed to open the message',
    );
  }
}

class _Challenge {
  final Uint8List value;
  final DateTime expiresAt;
  final CryptoVaultHpkeKeyPair keyPair;

  _Challenge(this.value, this.expiresAt, this.keyPair);
}
