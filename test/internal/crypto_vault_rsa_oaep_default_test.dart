import 'dart:convert';
import 'dart:typed_data';

import 'package:crypto_vault/crypto_vault.dart';
import 'package:crypto_vault/src/internal/crypto_vault_rsa_key_codec.dart';
import 'package:flutter_test/flutter_test.dart';

// Made with OpenSSL: a 2048-bit key, and 'Plain Text RSA' encrypted or signed.
final opensslPrivateKey = base64.decode(
    'MIIEvAIBADANBgkqhkiG9w0BAQEFAASCBKYwggSiAgEAAoIBAQCPDVGpoBtWdzy8ZH01'
    'vYpBveOH9RpFxlrPEVv3V/vBz4tHaim0Xvfl8bVe2rtuI1vH5+GtJ7n2yvM7vk2TJxxQ'
    'zhfU2vxwIV7Suj+1S0CUex25cPkGN4R6zIW0xcBlMgoGgTA/nN9XkuYPtpBMDQPjOyNc'
    'HdokJvAla271e9iZqxaogneopjs87BZkLCJmVolouzNGFKy5gM4eCZBcbvrWvg54/x43'
    '1XYuZgZArXkuJmVdhN3PmZVLtkwXa0/SVxX4slUhbVcumimH4OkCyH+d48CNwlSFvJ0C'
    'g3rvSyuodxKv8cV2zEKwmGsje6q2UbZOgLfghBPDe78yilNJd79hAgMBAAECggEAAbji'
    'U812psrWs1nuW/hFMtdrZtafk1l4/Gc0GT047bNm9NwlVmOSTnVjfpnZidDpKPX0tJX2'
    '2i7FUOHQo0XkRGDGzqw4P81XC+hsHe2jAGafC/19MgL3GFdgALYkw9MfZcamYw2rbq15'
    'EZVcFV5OvqyWl2RQnQDPAVRSyKfOCsOM7a2oe8BkbE+4onqXWJQfmczFLujlpzkL6vOD'
    'Y/3tkWp4o2pLmydqjzQ4bf8U8B+jMLb/OwWlKgiwsGxDJdlrTZbl3sxRG0x1rPZWP26r'
    'MGGt7YB5qKMO5BWg3CZYGHouIrsuJqmhDsJft7P9emgSwwvK1uN8U8p0IZUSMYQGVQKB'
    'gQDAAZoNeSYb4O9ltkrIImRKL4zIkAFOajAlE6pp8lkHYhjQ8YzjxU8cBBdiNhBpb9zl'
    'JLlVsPCNr4jaNljPWuFjmHA0qKPh80wQvbPjX0/XJlsHeAc6M1Oshi3AEBZxFGJ0YnMl'
    'bEUvAtFP7dVAcZ+xzsebY+3HMDRefJ18qwRidwKBgQC+utWLJc6V4kRp4biG/GmXLWFc'
    '3PwmI5w21LIZ68RUW6YyNbQWSU+ceoVE52ffAemu1HnJAX/DQLoGxS8xlhmAFOsFo+Es'
    'rVTrOm937ICRafMLw4LrPRZa3NsaAtSb0AQySSyTHRfgnMQICpduW42fjX6+0iOxt7CH'
    'T1RqDvfK5wKBgGOAsQAod2pdMFMqnCiJQiX77F6H2lVzzE16mobbM+4SlT+63kOvnear'
    '7B5WXDz33qbVWEKjNpaGkEpdfbq/oyxE9GkluABBYHsQhGfhnfOmiegd+MjdjpBK3Oy6'
    'qZaidL9RwdB0AopxUF22qBwEhjjUKzdJGxFt1sXcmJTh35zTAoGAL1dap9Yzh9qI1qsz'
    'TTYb021tLEqhv6m5HZb/uhVePv4cq3vO/nUl8JYsvCSgEKd95GpS7ESV/NX1Frcc9rbm'
    'D3ehul2qB5fiaxyvDFpEs1NUA4h813zrLpSBQdyP/zjLwduN19ox0gu3ULOoULki1wac'
    '/ipUt8j7ZSqYrlaWxOMCgYBJaWJ9gh+k3Kwjvirjau2sUDdgeB5jmQ4t7I3t4v3k85TS'
    'BZzbpSiBPS7p0WqB1htX9FLNrXSt+g5a0NHqyiLPEeRFTL008dOFbRsW/BQCwcZJCTqV'
    'jpqo+2CeAWWbNyFu2b3sxnaWVfF+2BAxuVZuW6DRlQI+ev+OB2IBd3yEaQ==');
final opensslPublicKey = base64.decode(
    'MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAjw1RqaAbVnc8vGR9Nb2KQb3j'
    'h/UaRcZazxFb91f7wc+LR2optF735fG1Xtq7biNbx+fhrSe59srzO75NkyccUM4X1Nr8'
    'cCFe0ro/tUtAlHsduXD5BjeEesyFtMXAZTIKBoEwP5zfV5LmD7aQTA0D4zsjXB3aJCbw'
    'JWtu9XvYmasWqIJ3qKY7POwWZCwiZlaJaLszRhSsuYDOHgmQXG761r4OeP8eN9V2LmYG'
    'QK15LiZlXYTdz5mVS7ZMF2tP0lcV+LJVIW1XLpoph+DpAsh/nePAjcJUhbydAoN670sr'
    'qHcSr/HFdsxCsJhrI3uqtlG2ToC34IQTw3u/MopTSXe/YQIDAQAB');
final opensslOaep = base64.decode(
    'bFCTwin3zu2wVM2q8S1S/rPq3V88g37/d5KwZMN3Yft1de8XmZZ3D/LLn4du2+Dce5GI'
    'AwjREwZ9lwoU1qt1zHDAF0BB+UDTJi9QwvZUKLwKRmH0GRJeu4CSZNDz+ufgcRekaeqH'
    'b7WNlcPGqjqXS9+GMRwxUsvdxpuJpC8GNmRDyx5ADPmbC3NlBWXNit+P/cAWCcVKwj9/'
    'os4jTXWN2Y1ZQ8PitTq/cC7vlXW/BneyzeNq9nGJfLxthTNecbBMOQ4g37IDXXhIzJxe'
    'fobilHjEc9ZH8RWUF6UVAUTkAYm2YyJpc07+21wodsrRYdef306tDEw2gPWDTrmqlmAb'
    'vg==');

Matcher throwsCode(CryptoVaultErrorCode code) => throwsA(
      isA<CryptoVaultException>().having((e) => e.code, 'code', code),
    );

void main() {
  final rsa = CryptoVaultRsaOaep();
  final data = utf8.encode('Plain Text RSA');
  late CryptoVaultKeyPair keyPair;

  setUpAll(() async => keyPair = await rsa.generateKey());

  Future<Uint8List> encrypt(Uint8List plainText) =>
      rsa.encrypt(publicKey: keyPair.publicKeyBytes, plainText: plainText);
  Future<Uint8List> decrypt(Uint8List encrypted) =>
      rsa.decrypt(privateKey: keyPair.privateKeyBytes, encrypted: encrypted);

  test('reads and writes the same DER keys as OpenSSL', () {
    expect(
      CryptoVaultRsaKeyCodec.encodePublicKey(
        CryptoVaultRsaKeyCodec.decodePublicKey(opensslPublicKey),
      ),
      opensslPublicKey,
    );
    expect(
      CryptoVaultRsaKeyCodec.encodePrivateKey(
        CryptoVaultRsaKeyCodec.decodePrivateKey(opensslPrivateKey),
      ),
      opensslPrivateKey,
    );
  });

  test('decrypts OpenSSL data', () async {
    expect(
      await rsa.decrypt(
        privateKey: opensslPrivateKey,
        encrypted: opensslOaep,
      ),
      data,
    );
  });

  test('encrypts the longest message and rejects a longer one', () async {
    final message = Uint8List(190)..fillRange(0, 190, 7);
    final encrypted = await encrypt(message);
    expect(encrypted, hasLength(256));
    expect(await decrypt(encrypted), message);
    await expectLater(
      encrypt(Uint8List(191)),
      throwsCode(CryptoVaultErrorCode.invalidArgument),
    );
  });

  test('rejects other key sizes', () async {
    await expectLater(
      rsa.generateKey(keySize: 1024),
      throwsCode(CryptoVaultErrorCode.invalidKeySize),
    );
  });

  test('rejects bytes that are not the expected key', () async {
    await expectLater(
      rsa.encrypt(publicKey: Uint8List(10), plainText: data),
      throwsCode(CryptoVaultErrorCode.invalidKey),
    );
    await expectLater(
      rsa.decrypt(privateKey: keyPair.publicKeyBytes, encrypted: opensslOaep),
      throwsCode(CryptoVaultErrorCode.invalidKey),
    );
  });

  test('fails with the wrong key, a changed byte or a wrong length', () async {
    await expectLater(
      decrypt(opensslOaep),
      throwsCode(CryptoVaultErrorCode.unknown),
    );
    await expectLater(
      decrypt((await encrypt(data))..[9] ^= 1),
      throwsCode(CryptoVaultErrorCode.unknown),
    );
    await expectLater(
      decrypt(Uint8List(255)),
      throwsCode(CryptoVaultErrorCode.invalidArgument),
    );
  });
}
