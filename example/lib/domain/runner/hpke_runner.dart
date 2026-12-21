import 'dart:convert';
import 'dart:typed_data';

import 'package:crypto_vault/crypto_vault.dart';
import 'package:example/data/dto/model/example_log.dart';
import 'package:example/domain/flow/hpke_flow.dart';
import 'package:example/domain/recipient/hpke_recipient.dart';

const _message = 'Passw0rd!';
const _identifier = 'user-42';

/// HPKE with the X25519 suite. The native library does the work on both
/// platforms. iOS needs version 17.
Future<void> hpkeX25519Runner(ExampleLog out) =>
    _run(out, CryptoVaultHpkeSuite.x25519);

/// HPKE with X-Wing, which also resists quantum computers. Android 17, or 12+
/// with SDK extension 22.
Future<void> hpkeXWingRunner(ExampleLog out) =>
    _run(out, CryptoVaultHpkeSuite.xWing);

Future<void> _run(ExampleLog out, CryptoVaultHpkeSuite suite) async {
  final hpke = CryptoVaultHpke();
  final supported = await hpke.isSupported(suite);
  out.text('Suite', suite.name);
  out.text('Supported on this device', supported);
  if (!supported) return;
  out.text('Plain text', _message);

  // Flow: the plugin call alone. Both sides pass the same `info`, and the app
  // still decides what those bytes hold.
  final info = Uint8List.fromList(utf8.encode('com.example.raw/message'));
  final pair = await hpke.generateKey(suite: suite);
  out.bytes('Flow: recipient public key', pair.publicKeyBytes);
  final sealed = await hpke.encrypt(
    recipientPublicKey: pair.publicKeyBytes,
    plainText: Uint8List.fromList(utf8.encode(_message)),
    info: info,
    suite: suite,
  );
  out.bytes('Flow: sealed (enc, cipher text, tag)', sealed);
  final opened = await hpke.decrypt(keyPair: pair, encrypted: sealed, info: info);
  out.text('Flow: opened', utf8.decode(opened));
  await pair.dispose();

  // Best practice: the same call inside the contract. The recipient issues a
  // single-use challenge with a key pair, `info` binds the flow, the identifier
  // and the challenge, and the pair is dropped after one message.
  var clock = DateTime.now();
  final recipient = HpkeRecipient(suite: suite, now: () => clock);
  final flow = HpkeFlow(recipient, now: () => clock);

  Future<bool> refused(Future<Object?> Function() action) async {
    try {
      await action();
      return false;
    } on CryptoVaultException {
      return true;
    }
  }

  final request = await flow.start(identifier: _identifier, message: _message);
  out.bytes('Best practice: payload', request.payload);
  out.text('Best practice: recipient received', await flow.submit(request));
  out.text(
    'Best practice: replay accepted',
    !await refused(() => flow.submit(request)),
  );

  final otherFlow = await flow.start(
    identifier: _identifier,
    message: _message,
    flow: 'transfer',
  );
  out.text(
    'Best practice: message opens in another flow',
    !await refused(() => flow.submit(otherFlow, asFlow: HpkeFlow.flowName)),
  );

  final other = await flow.start(identifier: _identifier, message: _message);
  out.text(
    'Best practice: message opens for another identifier',
    !await refused(
      () => flow.submit(
        HpkeRequest(
          flow: other.flow,
          identifier: 'user-43',
          payload: other.payload,
        ),
      ),
    ),
  );

  final late = await flow.start(identifier: _identifier, message: _message);
  clock = clock.add(const Duration(minutes: 3));
  out.text(
    'Best practice: expired challenge accepted',
    !await refused(() => flow.submit(late)),
  );
}
