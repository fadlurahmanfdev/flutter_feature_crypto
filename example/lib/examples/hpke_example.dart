import 'dart:convert';
import 'dart:developer';
import 'dart:typed_data';

import 'package:crypto_vault/crypto_vault.dart';
import 'package:cryptography/cryptography.dart';
import 'package:flutter/foundation.dart' show listEquals;

// Keys and secrets are logged on purpose: this is an example app with throwaway
// keys. Never log them in a real app.

const _message = 'Passw0rd!';
const _info = 'com.example.app/v1/message';

/// HPKE (RFC 9180) written out step by step, with X25519, HKDF-SHA256 and
/// AES-256-GCM. In a real app, call `CryptoVaultHpke` as in [hpkeExample]: it
/// does all of this for you.
Future<String> hpkeFullFlowExample() async {
  final x25519 = CryptoVaultX25519();
  final info = utf8.encode(_info);

  // 1. The recipient makes a key pair once and shares only the public key.
  //    The sender makes an ephemeral key pair for this message only.
  final recipient = await x25519.generateKey();
  _log('1. RECIPIENT PRIVATE KEY', recipient.privateKeyBytes);
  _log('1. RECIPIENT PUBLIC KEY', recipient.publicKeyBytes);
  final ephemeral = await x25519.generateKey();
  _log('1. EPHEMERAL PRIVATE KEY', ephemeral.privateKeyBytes);
  _log('1. EPHEMERAL PUBLIC KEY', ephemeral.publicKeyBytes);

  // 2. Shared secret. Each side uses its own private key and the other's
  //    public key, and both get the same 32 bytes.
  final senderSecret = await x25519.generateSharedSecret(
    privateKey: ephemeral.privateKeyBytes,
    peerPublicKey: recipient.publicKeyBytes,
  );
  final recipientSecret = await x25519.generateSharedSecret(
    privateKey: recipient.privateKeyBytes,
    peerPublicKey: ephemeral.publicKeyBytes,
  );
  _log('2. SENDER SHARED SECRET', senderSecret);
  _log('2. RECIPIENT SHARED SECRET', recipientSecret);

  // 3. Derive the AES key and nonce from the shared secret.
  final (senderKey, senderNonce) = await _keySchedule(
    sharedSecret: senderSecret,
    ephemeralPublicKey: ephemeral.publicKeyBytes,
    recipientPublicKey: recipient.publicKeyBytes,
    info: info,
  );
  _log('3. AES KEY', senderKey);
  _log('3. NONCE', senderNonce);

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
  _log('4. PAYLOAD', payload);

  // 5. The recipient reads the ephemeral public key from the payload, derives
  //    the same key and decrypts.
  final encapsulatedKey = payload.sublist(0, 32);
  final (recipientKey, recipientNonce) = await _keySchedule(
    sharedSecret: recipientSecret,
    ephemeralPublicKey: encapsulatedKey,
    recipientPublicKey: recipient.publicKeyBytes,
    info: info,
  );
  _log('5. RECIPIENT AES KEY', recipientKey);
  final plainText = await AesGcm.with256bits().decrypt(
    SecretBox(
      payload.sublist(32, payload.length - 16),
      nonce: recipientNonce,
      mac: Mac(payload.sublist(payload.length - 16)),
    ),
    secretKey: SecretKey(recipientKey),
  );
  log('5. DECRYPTED: ${utf8.decode(plainText)}');

  // 6. The library opens the same payload, so these steps are real HPKE.
  final opened = await CryptoVaultHpke().decrypt(
    recipientKeyPair: recipient,
    encrypted: payload,
    info: info,
  );
  log('6. CryptoVaultHpke DECRYPTED: ${utf8.decode(opened)}');

  return 'Shared secrets match: ${listEquals(senderSecret, recipientSecret)}\n'
      'AES keys match: ${listEquals(senderKey, recipientKey)}\n'
      'Decrypted: ${utf8.decode(plainText)}\n'
      'CryptoVaultHpke decrypted: ${utf8.decode(opened)}\n'
      'Every key and secret is in the debug log.';
}

/// HPKE as an app would use it. X-Wing runs only where the device supports it.
Future<String> hpkeExample() async {
  final hpke = CryptoVaultHpke();
  final info = utf8.encode(_info);
  final results = <String>[];

  for (final suite in CryptoVaultHpkeSuite.values) {
    if (!await hpke.isSupported(suite)) {
      results.add('${suite.name}: not supported on this device');
      continue;
    }
    final recipient = await hpke.generateKey(suite: suite);
    _log('${suite.name} PRIVATE KEY', recipient.privateKeyBytes);
    _log('${suite.name} PUBLIC KEY', recipient.publicKeyBytes);

    final encrypted = await hpke.encrypt(
      recipientPublicKey: recipient.publicKeyBytes,
      plainText: utf8.encode(_message),
      info: info,
      suite: suite,
    );
    _log('${suite.name} PAYLOAD', encrypted);

    final decrypted = await hpke.decrypt(
      recipientKeyPair: recipient,
      encrypted: encrypted,
      info: info,
      suite: suite,
    );
    results.add('${suite.name} decrypted: ${utf8.decode(decrypted)}');
  }

  return '${results.join('\n')}\nKeys are in the debug log.';
}

/// DHKEM's shared secret and the base mode key schedule of RFC 9180.
Future<(Uint8List, Uint8List)> _keySchedule({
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
  _log('3. KEM SHARED SECRET', kemSecret);

  final context = [
    0, // base mode: no sender authentication
    ...await _extract(hpke, [], 'psk_id_hash', []),
    ...await _extract(hpke, [], 'info_hash', info),
  ];
  final secret = await _extract(hpke, kemSecret, 'secret', []);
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

void _log(String name, List<int> bytes) =>
    log('$name: ${base64.encode(bytes)}');
