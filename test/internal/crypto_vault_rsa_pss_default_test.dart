import 'dart:convert';
import 'dart:typed_data';

import 'package:crypto_vault/crypto_vault.dart';
import 'package:flutter_test/flutter_test.dart';

// Made with OpenSSL: a 2048-bit key, and 'Plain Text RSA' encrypted or signed.
final opensslPublicKey = base64.decode(
    'MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAjw1RqaAbVnc8vGR9Nb2KQb3j'
    'h/UaRcZazxFb91f7wc+LR2optF735fG1Xtq7biNbx+fhrSe59srzO75NkyccUM4X1Nr8'
    'cCFe0ro/tUtAlHsduXD5BjeEesyFtMXAZTIKBoEwP5zfV5LmD7aQTA0D4zsjXB3aJCbw'
    'JWtu9XvYmasWqIJ3qKY7POwWZCwiZlaJaLszRhSsuYDOHgmQXG761r4OeP8eN9V2LmYG'
    'QK15LiZlXYTdz5mVS7ZMF2tP0lcV+LJVIW1XLpoph+DpAsh/nePAjcJUhbydAoN670sr'
    'qHcSr/HFdsxCsJhrI3uqtlG2ToC34IQTw3u/MopTSXe/YQIDAQAB');
final opensslPss = base64.decode(
    'H8fFQiFIh123EHeQ5tDiwM7kkT2pVbVg82LMbAW7ekQduPDGE7g7i/fKgN0P/g9duIvz'
    'pPXYfnCZyAfK18HvP3xNGkhRdRJ6Bclh9LZtKmQHB3S2f9kDKRQ20o7tUUfMK8cN5GYe'
    '5uwPfUNBXhxsBo1oszppttWSngVcSyKROP2MNQPpQCzHJTIUZ51UYLTzS+vLbNnD2Gqz'
    't/TsqiBj1avJ0o3KAoitZ3Llm1ISiELg9FYZBc/P1CxZlzLbYyFG2T4yAg7P+GZWLmF8'
    'piHKxgS6htmdLB//JV+Y0k6AdA6lT7Cxc3LVLTdW0X5CJR9jf6lquACE3+FDLHbj9sIu'
    'sw==');

Matcher throwsCode(CryptoVaultErrorCode code) => throwsA(
      isA<CryptoVaultException>().having((e) => e.code, 'code', code),
    );

void main() {
  final rsa = CryptoVaultRsaPss();
  final data = utf8.encode('Plain Text RSA');
  late CryptoVaultKeyPair keyPair;

  setUpAll(() async => keyPair = await rsa.generateKey());

  test('verifies an OpenSSL signature', () async {
    expect(
      await rsa.verify(
        publicKey: opensslPublicKey,
        data: data,
        signature: opensslPss,
      ),
      true,
    );
  });

  test('verifies its own signature and nothing else', () async {
    final signature =
        await rsa.sign(privateKey: keyPair.privateKeyBytes, data: data);

    Future<bool> verify(Uint8List data, Uint8List signature) => rsa.verify(
          publicKey: keyPair.publicKeyBytes,
          data: data,
          signature: signature,
        );

    expect(await verify(data, signature), true);
    expect(await verify(utf8.encode('other'), signature), false);
    expect(await verify(data, Uint8List.fromList(signature)..[9] ^= 1), false);
    expect(await verify(data, opensslPss), false);
    expect(await verify(data, Uint8List(256)), false);
    expect(await verify(data, Uint8List(10)), false);
    expect(await verify(data, Uint8List(256)..fillRange(0, 256, 255)), false);
  });

  test('rejects bytes that are not the expected key', () async {
    await expectLater(
      rsa.verify(publicKey: Uint8List(10), data: data, signature: opensslPss),
      throwsCode(CryptoVaultErrorCode.invalidKey),
    );
    await expectLater(
      rsa.sign(privateKey: keyPair.publicKeyBytes, data: data),
      throwsCode(CryptoVaultErrorCode.invalidKey),
    );
  });
}
