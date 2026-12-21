import 'dart:convert';
import 'dart:typed_data';

import 'package:crypto_vault/crypto_vault.dart';
import 'package:example/data/dto/model/example_log.dart';
import 'package:example/domain/contract/ecdh_contract.dart';
import 'package:example/domain/flow/ecdh_flow.dart';
import 'package:example/domain/recipient/ecdh_recipient.dart';
import 'package:flutter/foundation.dart' show listEquals;

const _message = 'Passw0rd!';
const _identifier = 'user-42';

/// X25519 with software keys on both sides. "Flow:" is the plain plugin call.
/// "Best practice:" is the same call inside the contract and the recipient.
Future<void> ecdhX25519SoftwareRunner(ExampleLog out) async {
  final x25519 = CryptoVaultX25519();
  await _run(
    out,
    suite: EcdhSuite.x25519,
    newRecipientKey: () async {
      final pair = await x25519.generateKey();
      return EcdhRecipientKey(
        publicKey: pair.publicKeyBytes,
        derive: (peer, info, salt) => x25519.deriveAesKey(
          privateKey: pair.privateKeyBytes,
          peerPublicKey: peer,
          info: info,
          salt: salt,
        ),
      );
    },
  );
}

/// P-256 with software keys on both sides.
Future<void> ecdhP256SoftwareRunner(ExampleLog out) async {
  final p256 = CryptoVaultP256();
  await _run(
    out,
    suite: EcdhSuite.p256,
    newRecipientKey: () async {
      final pair = await p256.generateKey();
      return EcdhRecipientKey(
        publicKey: pair.publicKeyBytes,
        derive: (peer, info, salt) => p256.deriveAesKey(
          privateKey: pair.privateKeyBytes,
          peerPublicKey: peer,
          info: info,
          salt: salt,
        ),
      );
    },
  );
}

/// P-256 where the recipient key lives in secure hardware. The sender is a
/// software key. Needs Android 12 or newer with StrongBox, or an iPhone with a
/// Secure Enclave.
Future<void> ecdhP256HardwareKeyRunner(ExampleLog out) async {
  final hardwareKey = CryptoVaultP256HardwareKey();
  const alias = 'example.ecdh.p256';
  if (await hardwareKey.isKeyExist(alias)) await hardwareKey.deleteKey(alias);
  // The Android library has no default for the level, so the app chooses.
  final publicKey = await hardwareKey.generateKey(
    alias,
    options: const CryptoVaultP256KeyOptions(
      android: CryptoVaultP256AndroidKeyOptions(
        hardwareLevel: CryptoVaultAndroidHardwareLevel.strongBox,
      ),
    ),
  );
  out.text('Recipient private key', 'Cannot be read out of the platform');
  try {
    await _run(
      out,
      suite: EcdhSuite.p256,
      newRecipientKey: () async => EcdhRecipientKey(
        publicKey: publicKey,
        derive: (peer, info, salt) => hardwareKey.deriveAesKey(
          alias: alias,
          peerPublicKey: peer,
          info: info,
          salt: salt,
        ),
      ),
    );
  } finally {
    await hardwareKey.deleteKey(alias);
  }
}

/// X25519 where the recipient key lives in Android Keystore. Android 13 or
/// newer. On iOS the class throws `algorithmNotSupported`.
Future<void> ecdhX25519AndroidKeyStoreRunner(ExampleLog out) async {
  final keyStore = CryptoVaultX25519AndroidKeyStore();
  const alias = 'example.ecdh.x25519';
  if (await keyStore.isKeyExist(alias)) await keyStore.deleteKey(alias);
  final publicKey = await keyStore.generateKey(alias);
  out.text('Recipient private key', 'Cannot be read out of the key store');
  try {
    await _run(
      out,
      suite: EcdhSuite.x25519,
      newRecipientKey: () async => EcdhRecipientKey(
        publicKey: publicKey,
        derive: (peer, info, salt) => keyStore.deriveAesKey(
          alias: alias,
          peerPublicKey: peer,
          info: info,
          salt: salt,
        ),
      ),
    );
  } finally {
    await keyStore.deleteKey(alias);
  }
}

Future<void> _run(
  ExampleLog out, {
  required EcdhSuite suite,
  required Future<EcdhRecipientKey> Function() newRecipientKey,
}) async {
  out.text('Plain text', _message);

  // Flow: the plugin call alone. Both sides pass the same `info` and `salt`, and
  // the app still decides what those bytes hold.
  final recipientKey = await newRecipientKey();
  final sender = await _newKeyPair(suite);
  final info = Uint8List.fromList(utf8.encode('com.example.raw/session-key'));
  final salt = Uint8List.fromList(utf8.encode('com.example.raw/salt'));
  out.bytes('Flow: recipient public key', recipientKey.publicKey);
  out.bytes('Flow: sender public key', sender.publicKeyBytes);
  final recipientSide = await recipientKey.derive(
    sender.publicKeyBytes,
    info,
    salt,
  );
  final senderSide = await _deriveWith(
    suite,
    sender.privateKeyBytes,
    recipientKey.publicKey,
    info,
    salt,
  );
  out.bytes('Flow: recipient AES key', recipientSide);
  out.bytes('Flow: sender AES key', senderSide);
  out.text('Flow: keys match', listEquals(recipientSide, senderSide));

  // Best practice: the same agreement inside the contract. The recipient issues
  // a single-use challenge, the sender signs the transcript, and each direction
  // has its own key.
  var clock = DateTime.now();
  final recipient = EcdhRecipient(
    suite: suite,
    newKey: newRecipientKey,
    now: () => clock,
  );
  final flow = suite == EcdhSuite.x25519
      ? EcdhFlow.x25519(recipient)
      : EcdhFlow.p256(recipient);
  await flow.register(_identifier);

  Future<bool> refused(Future<Object?> Function() action) async {
    try {
      await action();
      return false;
    } on CryptoVaultException {
      return true;
    }
  }

  final request = await flow.start(identifier: _identifier, message: _message);
  out.bytes('Best practice: sealed message', request.payload);
  final accepted = await flow.submit(request);
  out.text('Best practice: recipient received', accepted.message);
  out.text(
    'Best practice: sender opens the reply',
    await flow.open(request, accepted.reply),
  );
  out.text(
    'Best practice: reply opens under the other direction key',
    await refused(
      () => flow.open(
        request,
        accepted.reply,
        purpose: EcdhContract.senderToRecipient,
      ),
    ),
  );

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
    'Best practice: another flow label accepted',
    !await refused(() => flow.submit(otherFlow)),
  );
  final stranger = await flow.start(identifier: 'user-99', message: _message);
  out.text(
    'Best practice: unregistered sender accepted',
    !await refused(() => flow.submit(stranger)),
  );
  final late = await flow.start(identifier: _identifier, message: _message);
  clock =
      clock.add(EcdhContract.challengeLifetime + const Duration(seconds: 1));
  out.text(
    'Best practice: expired challenge accepted',
    !await refused(() => flow.submit(late)),
  );
}

Future<CryptoVaultKeyPair> _newKeyPair(EcdhSuite suite) =>
    suite == EcdhSuite.x25519
        ? CryptoVaultX25519().generateKey()
        : CryptoVaultP256().generateKey();

Future<Uint8List> _deriveWith(
  EcdhSuite suite,
  Uint8List privateKey,
  Uint8List peerPublicKey,
  Uint8List info,
  Uint8List salt,
) =>
    suite == EcdhSuite.x25519
        ? CryptoVaultX25519().deriveAesKey(
            privateKey: privateKey,
            peerPublicKey: peerPublicKey,
            info: info,
            salt: salt,
          )
        : CryptoVaultP256().deriveAesKey(
            privateKey: privateKey,
            peerPublicKey: peerPublicKey,
            info: info,
            salt: salt,
          );
