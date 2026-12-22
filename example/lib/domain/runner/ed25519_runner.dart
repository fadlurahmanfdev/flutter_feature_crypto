import 'dart:typed_data';

import 'package:crypto_vault/crypto_vault.dart';
import 'package:example/data/dto/model/example_log.dart';
import 'package:example/domain/contract/ed25519_contract.dart';

const _content = 'login as user-42';

/// Signs and verifies with a key held by the app. The signed bytes come from
/// the contract.
Future<void> ed25519SoftwareRunner(ExampleLog out) async {
  final ed25519 = CryptoVaultEd25519();
  final keyPair = await ed25519.generateKey();
  final message = Ed25519Contract.signedMessage(_content);

  out.text('Content', _content);
  out.bytes('Public key', keyPair.publicKeyBytes);
  final signature =
      await ed25519.sign(privateKey: keyPair.privateKeyBytes, data: message);
  out.bytes('Signature', signature);
  out.text(
    'Signature verified',
    await ed25519.verify(
      publicKey: keyPair.publicKeyBytes,
      data: message,
      signature: signature,
    ),
  );
  out.text(
    'Verified with another content',
    await ed25519.verify(
      publicKey: keyPair.publicKeyBytes,
      data: Ed25519Contract.signedMessage('login as user-43'),
      signature: signature,
    ),
  );
}

/// Signs with a key kept by the platform. The identifier is the Keystore alias
/// on Android and the Secure Enclave key tag on iOS. The class has no verify,
/// so the public key goes to the software class. The public key is returned
/// only when the key is made, and there is no delete yet, so a key from an
/// earlier run is reused and its signature is not verified. Needs Android 13 or
/// newer, or an iPhone with a Secure Enclave.
Future<void> ed25519HardwareKeyRunner(ExampleLog out) async {
  final hardwareKey = CryptoVaultEd25519HardwareKey();
  const identifier = 'example.ed25519.hardware';
  final message = Ed25519Contract.signedMessage(_content);

  Uint8List? publicKey;
  try {
    publicKey = await hardwareKey.generateKey(identifier);
    out.bytes('Public key', publicKey);
  } on CryptoVaultException catch (error) {
    if (error.code != CryptoVaultErrorCode.keyAlreadyExists) rethrow;
    out.text('Generate key', 'Key exists from an earlier run, reused');
  }

  out.text('Content', _content);
  final signature =
      await hardwareKey.sign(identifier: identifier, data: message);
  out.bytes('Signature', signature);
  if (publicKey != null) {
    out.text(
      'Signature verified',
      await CryptoVaultEd25519().verify(
        publicKey: publicKey,
        data: message,
        signature: signature,
      ),
    );
  }
}
