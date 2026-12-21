import 'dart:convert';
import 'dart:typed_data';

import 'package:crypto_vault/crypto_vault.dart';
import 'package:example/domain/contract/hpke_contract.dart';
import 'package:example/domain/recipient/hpke_recipient.dart';

/// One request from the sender: what goes over the wire.
class HpkeRequest {
  final String flow;
  final String identifier;
  final Uint8List payload;

  const HpkeRequest({
    required this.flow,
    required this.identifier,
    required this.payload,
  });
}

/// The order of steps for one message: ask the recipient for a challenge and a
/// public key, check the expiry, build `info`, seal, add the header. The
/// recipient then consumes the challenge and opens the message.
class HpkeFlow {
  /// The flow name that goes into the label of `info`.
  static const flowName = 'login';

  final HpkeRecipient recipient;
  final CryptoVaultHpke _hpke = CryptoVaultHpke();
  final DateTime Function() _now;

  HpkeFlow(this.recipient, {DateTime Function()? now})
      : _now = now ?? DateTime.now;

  /// Sender side, steps 1 to 3 of the request flow.
  Future<HpkeRequest> start({
    required String identifier,
    required String message,
    String flow = flowName,
  }) async {
    final content = Uint8List.fromList(utf8.encode(message));
    HpkeContract.checkSize(content);
    final offer = await recipient.issueChallenge(identifier);
    // The sender checks the expiry before it spends work on the message.
    if (_now().isAfter(offer.expiresAt)) {
      throw const CryptoVaultException(
        code: CryptoVaultErrorCode.invalidArgument,
        message: 'The challenge has expired',
      );
    }
    final sealed = await _hpke.encrypt(
      recipientPublicKey: offer.publicKey,
      plainText: content,
      info: HpkeContract.info(
        flow: flow,
        identifier: identifier,
        challenge: offer.challenge,
        expiresAt: offer.expiresAt,
      ),
      suite: recipient.suite,
    );
    return HpkeRequest(
      flow: flow,
      identifier: identifier,
      payload: HpkeContract.pack(sealed),
    );
  }

  /// Recipient side, steps 1 to 7 of the verify flow. Returns the message.
  Future<String> submit(HpkeRequest request, {String? asFlow}) async {
    final content = await recipient.receive(
      flow: asFlow ?? request.flow,
      identifier: request.identifier,
      payload: request.payload,
    );
    return utf8.decode(content);
  }
}
