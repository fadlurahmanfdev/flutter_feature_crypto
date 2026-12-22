import 'dart:convert';
import 'dart:typed_data';

import 'package:crypto_vault/crypto_vault.dart';
import 'package:example/data/dto/model/example_log.dart';
import 'package:example/domain/contract/aes_contract.dart';

const _message = 'Passw0rd!';
final _plainText = Uint8List.fromList(utf8.encode(_message));

/// Encrypts and decrypts with a key held by the app. The `aad` comes from the
/// contract, so the message opens only for the record it was sealed for.
Future<void> aesSoftwareRunner(ExampleLog out) async {
  final aes = CryptoVaultAes();
  final key = aes.generateKey();

  out.text('Plain text', _message);
  final sealed = await aes.encrypt(
    key: key,
    plainText: _plainText,
    aad: AesContract.aad('note/42'),
  );
  out.bytes('Encrypted (nonce, cipher text, tag)', sealed);

  final opened = await aes.decrypt(
    key: key,
    payload: sealed,
    aad: AesContract.aad('note/42'),
  );
  out.text('Decrypted', utf8.decode(opened));

  try {
    await aes.decrypt(
      key: key,
      payload: sealed,
      aad: AesContract.aad('note/43'),
    );
    out.text('Opens under another record ID', true);
  } on CryptoVaultException {
    out.text('Opens under another record ID', false);
  }
}

/// Makes a key kept by the platform, then encrypts and decrypts with it. The identifier is
/// the Keystore alias on Android and the Secure Enclave key tag on iOS. The
/// `aad` comes from the contract. There is no delete yet, so a key from an
/// earlier run is reused.
Future<void> aesHardwareKeyRunner(ExampleLog out) async {
  final aesHardwareKey = CryptoVaultAesHardwareKey();
  const identifier = 'example.aes.hardware';

  try {
    await aesHardwareKey.generateKey(
      identifier,
      options:
          const CryptoVaultAesKeyOptions(android: AesContract.androidOptions),
    );
    out.text('Generate key', 'Key created and stored');
  } on CryptoVaultException catch (error) {
    if (error.code != CryptoVaultErrorCode.keyAlreadyExists) rethrow;
    out.text('Generate key', 'Key exists from an earlier run, reused');
  }

  out.text('Plain text', _message);
  final aad = AesContract.aad('note/42');
  final encrypted = await aesHardwareKey.encrypt(
    identifier: identifier,
    plainText: _plainText,
    aad: aad,
  );
  out.bytes('Encrypted (nonce, cipher text, tag)', encrypted);

  final decrypted = await aesHardwareKey.decrypt(
    identifier: identifier,
    payload: encrypted,
    aad: aad,
  );
  out.text('Decrypted', utf8.decode(decrypted));

  try {
    await aesHardwareKey.decrypt(
      identifier: identifier,
      payload: encrypted,
      aad: AesContract.aad('note/43'),
    );
    out.text('Opens under another record ID', true);
  } on CryptoVaultException {
    out.text('Opens under another record ID', false);
  }
}
