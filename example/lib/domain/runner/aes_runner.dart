import 'dart:convert';
import 'dart:typed_data';

import 'package:crypto_vault/crypto_vault.dart';
import 'package:example/data/dto/model/example_log.dart';
import 'package:example/domain/contract/aes_contract.dart';
import 'package:example/domain/flow/aes_flow.dart';

const _message = 'Passw0rd!';
const _recordId = 'note/42';

Uint8List get _plainText => Uint8List.fromList(utf8.encode(_message));

/// Runs the software key twice. "Flow:" is the plain plugin call. "Best
/// practice:" is the same call inside the contract of this app.
Future<void> aesSoftwareRunner(ExampleLog out) async {
  final aes = CryptoVaultAes();
  out.text('Plain text', _message);

  // Flow: the plugin call alone. The app still chooses the aad bytes.
  final key = aes.generateKey();
  final aad =
      Uint8List.fromList(utf8.encode('crypto_vault.example/v1/aes/raw'));
  final sealed = await aes.encrypt(key: key, plainText: _plainText, aad: aad);
  out.bytes('Flow: sealed (nonce, cipher text, tag)', sealed);
  final opened = await aes.decrypt(key: key, payload: sealed, aad: aad);
  out.text('Flow: decrypted', utf8.decode(opened));

  // Best practice: label, key ID, version and rotation come from the contract.
  final flow = AesSoftwareFlow(aes)..rotate();
  await _bestPractice(
    out,
    seal: flow.seal,
    open: flow.open,
    rotate: () async => flow.rotate(),
  );
}

/// Makes a key kept by the platform, then encrypts with it. The identifier is
/// the Keystore alias on Android and the Secure Enclave key tag on iOS. There
/// is no delete yet, so a key from an earlier run is reused.
Future<void> aesHardwareKeyRunner(ExampleLog out) async {
  final keyStore = CryptoVaultAesHardwareKey();
  const identifier = 'example.aes.hardware';

  try {
    await keyStore.generateKey(
      identifier,
      options:
          const CryptoVaultAesKeyOptions(android: AesContract.androidOptions),
    );
    out.text('Flow: generateKey', 'Key created and stored');
  } on CryptoVaultException catch (error) {
    if (error.code != CryptoVaultErrorCode.keyAlreadyExists) rethrow;
    out.text('Flow: generateKey', 'Key exists from an earlier run, reused');
  }

  out.text('Plain text', _message);
  final encrypted =
      await keyStore.encrypt(identifier: identifier, plainText: _plainText);
  out.bytes('Flow: encrypted (nonce, cipher text, tag)', encrypted);
}

typedef _Seal = Future<Uint8List> Function({
  required String recordId,
  required Uint8List plainText,
});

typedef _Open = Future<Uint8List> Function({
  required String recordId,
  required Uint8List payload,
});

Future<void> _bestPractice(
  ExampleLog out, {
  required _Seal seal,
  required _Open open,
  required Future<int> Function() rotate,
}) async {
  final first = await seal(recordId: _recordId, plainText: _plainText);
  out.bytes('Best practice: payload (version, key ID, sealed)', first);
  out.text('Best practice: key ID in header', first[4]);
  out.text(
    'Best practice: decrypted',
    utf8.decode(await open(recordId: _recordId, payload: first)),
  );

  // Another record ID changes the aad, so the payload does not open.
  final moved = await _opens(open, recordId: 'note/43', payload: first);
  out.text('Best practice: opens under another record ID', moved);

  // A rotation makes a new key. The old payload still opens.
  final newKeyId = await rotate();
  final second = await seal(recordId: _recordId, plainText: _plainText);
  out.text('Best practice: key ID after rotation', newKeyId);
  out.text('Best practice: new payload key ID', second[4]);
  out.text(
    'Best practice: old payload opens after rotation',
    utf8.decode(await open(recordId: _recordId, payload: first)),
  );
}

Future<bool> _opens(
  _Open open, {
  required String recordId,
  required Uint8List payload,
}) async {
  try {
    await open(recordId: recordId, payload: payload);
    return true;
  } on CryptoVaultException {
    return false;
  }
}
