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

/// Runs the key store twice, as [aesSoftwareRunner] does.
Future<void> aesHardwareKeyRunner(ExampleLog out) async {
  final keyStore = CryptoVaultAesHardwareKey();
  out.text('Plain text', _message);

  const alias = 'example.aes.raw';
  final aad =
      Uint8List.fromList(utf8.encode('crypto_vault.example/v1/aes/raw'));
  if (await keyStore.isKeyExist(alias)) await keyStore.deleteKey(alias);
  await keyStore.generateKey(
    alias,
    options: const CryptoVaultAesKeyOptions(
      android: AesContract.androidOptions,
      ios: AesContract.iosOptions,
    ),
  );
  final sealed = await keyStore.encrypt(
    alias: alias,
    plainText: _plainText,
    aad: aad,
  );
  out.text('Flow: key', 'Cannot be read out of the key store');
  out.bytes('Flow: sealed (nonce, cipher text, tag)', sealed);
  final opened =
      await keyStore.decrypt(alias: alias, payload: sealed, aad: aad);
  out.text('Flow: decrypted', utf8.decode(opened));
  await keyStore.deleteKey(alias);

  final flow = AesHardwareKeyFlow(keyStore, aliasPrefix: 'example.aes.flow');
  try {
    await flow.rotate();
    await _bestPractice(
      out,
      seal: flow.seal,
      open: flow.open,
      rotate: flow.rotate,
    );
  } finally {
    await flow.deleteAll();
  }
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
