import 'dart:math';
import 'dart:typed_data';

import 'package:crypto_vault/crypto_vault.dart';
import 'package:example/domain/contract/ed25519_contract.dart';

/// A stand-in for the server that verifies signatures. The plugin runs on the
/// device, so the example keeps the recipient in the app. A real recipient is a
/// backend with a database.
///
/// It holds a key registry (key ID to public key and status) and a single-use
/// challenge store. It trusts nothing in the payload except the key ID, and it
/// rebuilds the signed message from its own state.
class Ed25519Recipient {
  final CryptoVaultEd25519 _ed25519 = CryptoVaultEd25519();
  final DateTime Function() _now;
  final Random _random = Random.secure();
  final Map<int, _RegisteredKey> _keys = {};
  final Map<String, _Challenge> _challenges = {};

  Ed25519Recipient({DateTime Function()? now}) : _now = now ?? DateTime.now;

  /// Registers a public key under [keyId] and retires every other key. The
  /// retired keys stay in the registry, but they no longer verify. A real
  /// registry authenticates the enrollment and checks that the signer holds the
  /// private key. The example skips that and says so.
  void enroll(int keyId, Uint8List publicKey) {
    for (final key in _keys.values) {
      key.active = false;
    }
    _keys[keyId] = _RegisteredKey(publicKey);
  }

  /// Issues a single-use challenge for [identifier] and returns it with its
  /// expiry. A second challenge for the same identifier replaces the first.
  ({Uint8List challenge, DateTime expiresAt}) issueChallenge(
    String identifier,
  ) {
    final challenge = Uint8List.fromList(
      List.generate(
          Ed25519Contract.challengeLength, (_) => _random.nextInt(256)),
    );
    final expiresAt = _now().add(Ed25519Contract.challengeLifetime);
    _challenges[identifier] = _Challenge(challenge, expiresAt);
    return (challenge: challenge, expiresAt: expiresAt);
  }

  /// Verifies a payload for one flow. Any failure ends in the same error, so a
  /// caller cannot tell which check failed.
  ///
  /// Order: length and version, key by ID (active only), challenge consumed
  /// before verifying, freshness, message rebuilt, signature checked. The
  /// content is used only after this returns.
  Future<void> verify({
    required String flow,
    required String identifier,
    required Uint8List content,
    required Uint8List payload,
  }) async {
    final parts = Ed25519Contract.unpack(payload);
    final key = parts == null ? null : _keys[parts.keyId];
    // The challenge is taken out first, so two requests cannot both pass.
    final challenge = _challenges.remove(identifier);

    var accepted = false;
    if (parts != null &&
        key != null &&
        key.active &&
        challenge != null &&
        !_now().isAfter(challenge.expiresAt) &&
        content.length <= Ed25519Contract.maxContentLength) {
      accepted = await _ed25519.verify(
        publicKey: key.publicKey,
        data: Ed25519Contract.signedMessage(
          flow: flow,
          keyId: parts.keyId,
          identifier: identifier,
          challenge: challenge.value,
          expiresAt: challenge.expiresAt,
          content: content,
        ),
        signature: parts.signature,
      );
    }
    if (!accepted) {
      throw const CryptoVaultException(
        code: CryptoVaultErrorCode.integrityCheckFailed,
        message: 'Failed to verify the signature',
      );
    }
  }
}

class _RegisteredKey {
  final Uint8List publicKey;
  bool active = true;

  _RegisteredKey(this.publicKey);
}

class _Challenge {
  final Uint8List value;
  final DateTime expiresAt;

  _Challenge(this.value, this.expiresAt);
}
