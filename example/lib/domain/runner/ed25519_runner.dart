import 'dart:convert';
import 'dart:typed_data';

import 'package:crypto_vault/crypto_vault.dart';
import 'package:example/data/dto/model/example_log.dart';
import 'package:example/domain/flow/ed25519_flow.dart';
import 'package:example/domain/recipient/ed25519_recipient.dart';

const _message = 'Passw0rd!';
const _identifier = 'user-42';

Uint8List get _content =>
    Uint8List.fromList(utf8.encode('login as $_identifier'));

/// Runs the software key twice. "Flow:" is the plain plugin call. "Best
/// practice:" is the same call inside the contract and the recipient.
Future<void> ed25519SoftwareRunner(ExampleLog out) async {
  final ed25519 = CryptoVaultEd25519();
  final data = Uint8List.fromList(utf8.encode(_message));
  out.text('Data to sign', _message);

  // Flow: the plugin call alone. The app still chooses the bytes to sign.
  final keyPair = await ed25519.generateKey();
  out.bytes('Flow: public key', keyPair.publicKeyBytes);
  final signature = await ed25519.sign(
    privateKey: keyPair.privateKeyBytes,
    data: data,
  );
  out.bytes('Flow: signature', signature);
  out.text(
    'Flow: signature verified',
    await ed25519.verify(
      publicKey: keyPair.publicKeyBytes,
      data: data,
      signature: signature,
    ),
  );

  await _bestPractice(out, Ed25519Flow.software(ed25519, Ed25519Recipient()));
}

/// Runs the hardware key twice, as [ed25519SoftwareRunner] does. Needs Android 13
/// or newer, or an iPhone with a Secure Enclave.
Future<void> ed25519HardwareKeyRunner(ExampleLog out) async {
  final hardwareKey = CryptoVaultEd25519HardwareKey();
  final software = CryptoVaultEd25519();
  final data = Uint8List.fromList(utf8.encode(_message));
  out.text('Data to sign', _message);

  const alias = 'example.ed25519.raw';
  if (await hardwareKey.isKeyExist(alias)) await hardwareKey.deleteKey(alias);
  final publicKey = await hardwareKey.generateKey(alias);
  try {
    out.bytes('Flow: public key', publicKey);
    out.text('Flow: private key', 'Cannot be read out of the platform');
    final signature = await hardwareKey.sign(alias: alias, data: data);
    out.bytes('Flow: signature', signature);
    // This class has no verify. The public key goes to the software class.
    out.text(
      'Flow: signature verified',
      await software.verify(
        publicKey: publicKey,
        data: data,
        signature: signature,
      ),
    );
  } finally {
    await hardwareKey.deleteKey(alias);
  }

  final flow = Ed25519Flow.hardwareKey(
    hardwareKey,
    Ed25519Recipient(),
    aliasPrefix: 'example.ed25519.flow',
  );
  try {
    await _bestPractice(out, flow);
  } finally {
    await flow.deleteAll();
  }
}

Future<void> _bestPractice(ExampleLog out, Ed25519Flow flow) async {
  await flow.rotate();
  final recipient = flow.recipient;

  Future<bool> accepted(Uint8List payload,
          {String flowName = Ed25519Flow.flowName}) =>
      recipient
          .verify(
            flow: flowName,
            identifier: _identifier,
            content: _content,
            payload: payload,
          )
          .then((_) => true, onError: (Object _) => false);

  final payload = await flow.signChallenge(
    identifier: _identifier,
    content: _content,
  );
  out.bytes('Best practice: payload (version, key ID, signature)', payload);
  out.text('Best practice: accepted', await accepted(payload));
  // The challenge was consumed, so the same payload is a replay.
  out.text('Best practice: accepted again (replay)', await accepted(payload));

  final otherFlow = await flow.signChallenge(
    identifier: _identifier,
    content: _content,
  );
  out.text(
    'Best practice: accepted under another flow label',
    await accepted(otherFlow, flowName: 'transfer'),
  );

  final unknownKey = Uint8List.fromList(
    await flow.signChallenge(identifier: _identifier, content: _content),
  )..[4] ^= 1;
  out.text(
    'Best practice: accepted with an unknown key ID',
    await accepted(unknownKey),
  );

  // A rotation retires the old key. What it signed before is refused after.
  final beforeRotation = await flow.signChallenge(
    identifier: _identifier,
    content: _content,
  );
  final newKeyId = await flow.rotate();
  out.text('Best practice: key ID after rotation', newKeyId);
  out.text(
    'Best practice: old key accepted after rotation',
    await accepted(beforeRotation),
  );
  out.text(
    'Best practice: new key accepted after rotation',
    await accepted(
      await flow.signChallenge(identifier: _identifier, content: _content),
    ),
  );
}
