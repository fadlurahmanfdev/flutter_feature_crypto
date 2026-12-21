import 'dart:convert';
import 'dart:typed_data';

import 'package:crypto_vault/crypto_vault.dart';
import 'package:cryptography/cryptography.dart';
import 'package:example/data/dto/model/example_log.dart';
import 'package:flutter/foundation.dart' show listEquals;

const _message = 'Passw0rd!';
const _info = 'com.fadlurahmanfdev.example/v1/message';

/// The raw X25519 secret. The plugin never returns it, because it is not a key.
/// HPKE needs it for its key schedule, so this example takes it from the
/// `cryptography` package.
Future<Uint8List> _sharedSecret(Uint8List privateKey, Uint8List peer) async {
  final algorithm = X25519();
  final secret = await algorithm.sharedSecretKey(
    keyPair: await algorithm.newKeyPairFromSeed(privateKey),
    remotePublicKey: SimplePublicKey(peer, type: KeyPairType.x25519),
  );
  return Uint8List.fromList(await secret.extractBytes());
}

/// HPKE (RFC 9180) written out step by step, with X25519, HKDF-SHA256 and
/// AES-256-GCM. In a real app, call `CryptoVaultHpke` as in [hpkeX25519Example]: it
/// does all of this for you.
Future<void> hpkeFullFlowExample(ExampleLog out) async {
  final x25519 = CryptoVaultX25519();
  final info = utf8.encode(_info);
  out.text('Suite', 'X25519, HKDF-SHA256, AES-256-GCM');
  out.text('Plain text', _message);
  out.text('Info', _info);

  // 1. The recipient makes a key pair once and shares only the public key.
  //    The sender makes an ephemeral key pair for this message only.
  final recipient = await x25519.generateKey();
  out.bytes('1. Recipient public key', recipient.publicKeyBytes);
  out.text('1. Recipient private key', 'Stays on the recipient, never sent');
  final ephemeral = await x25519.generateKey();
  out.bytes('1. Ephemeral public key', ephemeral.publicKeyBytes);
  out.bytes('1. Ephemeral private key', ephemeral.privateKeyBytes);

  // 2. Shared secret. Each side uses its own private key and the other's
  //    public key, and both get the same 32 bytes.
  final senderSecret = await _sharedSecret(
    ephemeral.privateKeyBytes,
    recipient.publicKeyBytes,
  );
  final recipientSecret = await _sharedSecret(
    recipient.privateKeyBytes,
    ephemeral.publicKeyBytes,
  );
  out.bytes('2. Sender shared secret', senderSecret);
  out.bytes('2. Recipient shared secret', recipientSecret);
  out.text(
    '2. Shared secrets match',
    listEquals(senderSecret, recipientSecret),
  );

  // 3. Derive the AES key and nonce from the shared secret.
  final (senderKey, senderNonce) = await _keySchedule(
    out: out,
    side: '3. Sender',
    sharedSecret: senderSecret,
    ephemeralPublicKey: ephemeral.publicKeyBytes,
    recipientPublicKey: recipient.publicKeyBytes,
    info: info,
  );
  out.bytes('3. Sender AES key', senderKey);
  out.bytes('3. Sender nonce', senderNonce);

  // 4. Encrypt. The payload is the ephemeral public key, then the cipher text
  //    and its tag. The ephemeral private key is thrown away.
  final box = await AesGcm.with256bits().encrypt(
    utf8.encode(_message),
    secretKey: SecretKey(senderKey),
    nonce: senderNonce,
  );
  final payload = Uint8List.fromList(
    [...ephemeral.publicKeyBytes, ...box.cipherText, ...box.mac.bytes],
  );
  out.bytes('4. Cipher text', box.cipherText);
  out.bytes('4. Tag', box.mac.bytes);
  out.bytes('4. Payload', payload);

  // 5. The recipient reads the ephemeral public key from the payload, derives
  //    the same key and decrypts.
  final receivedPublicKey = payload.sublist(0, 32);
  out.bytes('5. Ephemeral public key from the payload', receivedPublicKey);
  final (recipientKey, recipientNonce) = await _keySchedule(
    out: out,
    side: '5. Recipient',
    sharedSecret: recipientSecret,
    ephemeralPublicKey: receivedPublicKey,
    recipientPublicKey: recipient.publicKeyBytes,
    info: info,
  );
  out.bytes('5. Recipient AES key', recipientKey);
  out.bytes('5. Recipient nonce', recipientNonce);
  out.text('5. AES keys match', listEquals(senderKey, recipientKey));
  final plainText = await AesGcm.with256bits().decrypt(
    SecretBox(
      payload.sublist(32, payload.length - 16),
      nonce: recipientNonce,
      mac: Mac(payload.sublist(payload.length - 16)),
    ),
    secretKey: SecretKey(recipientKey),
  );
  out.text('5. Decrypted', utf8.decode(plainText));

  // 6. The library opens the same payload, so these steps are real HPKE.
  final opened = await CryptoVaultHpke().decrypt(
    recipientKeyPair: recipient,
    encrypted: payload,
    info: info,
  );
  out.text('6. CryptoVaultHpke decrypted', utf8.decode(opened));
}

/// HPKE as an app would use it.
Future<void> hpkeX25519Example(ExampleLog out) =>
    _hpke(out, CryptoVaultHpkeSuite.x25519);

/// X-Wing runs only where the device supports it.
Future<void> hpkeXWingExample(ExampleLog out) =>
    _hpke(out, CryptoVaultHpkeSuite.xWing);

Future<void> _hpke(ExampleLog out, CryptoVaultHpkeSuite suite) async {
  final hpke = CryptoVaultHpke();
  final info = utf8.encode(_info);
  out.text('Suite', suite.name);
  out.text('Plain text', _message);
  out.text('Info', _info);

  if (!await hpke.isSupported(suite)) {
    out.text('Result', '${suite.name} is not supported on this device');
    return;
  }
  final recipient = await hpke.generateKey(suite: suite);
  out.bytes('Recipient public key', recipient.publicKeyBytes);
  out.text('Recipient private key', 'Stays on the recipient, never sent');

  final payload = await hpke.encrypt(
    recipientPublicKey: recipient.publicKeyBytes,
    plainText: utf8.encode(_message),
    info: info,
    suite: suite,
  );
  // HPKE calls the start of the payload the "encapsulated key". For X25519 it
  // is the 32-byte ephemeral public key. For X-Wing it is 1120 bytes: an
  // ML-KEM-768 cipher text and then the ephemeral public key. The ephemeral
  // private key never leaves encrypt().
  final isX25519 = suite == CryptoVaultHpkeSuite.x25519;
  final keyLength = isX25519 ? 32 : 1120;
  out.bytes(
    isX25519 ? 'Ephemeral public key' : 'Encapsulated key',
    payload.sublist(0, keyLength),
  );
  out.bytes('Cipher text and tag', payload.sublist(keyLength));
  out.bytes('Payload', payload);

  final decrypted = await hpke.decrypt(
    recipientKeyPair: recipient,
    encrypted: payload,
    info: info,
    suite: suite,
  );
  out.text('Decrypted', utf8.decode(decrypted));
}

/// DHKEM's shared secret and the base mode key schedule of RFC 9180.
Future<(Uint8List, Uint8List)> _keySchedule({
  required ExampleLog out,
  required String side,
  required Uint8List sharedSecret,
  required Uint8List ephemeralPublicKey,
  required Uint8List recipientPublicKey,
  required Uint8List info,
}) async {
  // Suite ids: KEM 0x0020 = X25519, KDF 0x0001 = HKDF-SHA256,
  // AEAD 0x0002 = AES-256-GCM.
  final kem = [...ascii.encode('KEM'), 0, 0x20];
  final hpke = [...ascii.encode('HPKE'), 0, 0x20, 0, 0x01, 0, 0x02];

  final kemSecret = await _expand(
    kem,
    await _extract(kem, [], 'eae_prk', sharedSecret),
    'shared_secret',
    [...ephemeralPublicKey, ...recipientPublicKey],
    32,
  );
  out.bytes('$side KEM shared secret', kemSecret);

  final context = [
    0, // base mode: no sender authentication
    ...await _extract(hpke, [], 'psk_id_hash', []),
    ...await _extract(hpke, [], 'info_hash', info),
  ];
  final secret = await _extract(hpke, kemSecret, 'secret', []);
  out.bytes('$side key schedule context', context);
  out.bytes('$side key schedule secret', secret);
  return (
    await _expand(hpke, secret, 'key', context, 32),
    await _expand(hpke, secret, 'base_nonce', context, 12),
  );
}

/// HKDF-Extract with HPKE's labels.
Future<Uint8List> _extract(
  List<int> suiteId,
  List<int> salt,
  String label,
  List<int> inputKey,
) {
  return _hmac(
    salt.isEmpty ? Uint8List(32) : salt,
    [
      ...ascii.encode('HPKE-v1'),
      ...suiteId,
      ...ascii.encode(label),
      ...inputKey,
    ],
  );
}

/// HKDF-Expand with HPKE's labels, for at most one SHA-256 block.
Future<Uint8List> _expand(
  List<int> suiteId,
  List<int> pseudoRandomKey,
  String label,
  List<int> info,
  int length,
) async {
  final block = await _hmac(pseudoRandomKey, [
    0,
    length,
    ...ascii.encode('HPKE-v1'),
    ...suiteId,
    ...ascii.encode(label),
    ...info,
    1, // block counter
  ]);
  return block.sublist(0, length);
}

Future<Uint8List> _hmac(List<int> key, List<int> data) async {
  final mac = await Hmac.sha256().calculateMac(data, secretKey: SecretKey(key));
  return Uint8List.fromList(mac.bytes);
}
