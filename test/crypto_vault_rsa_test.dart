import 'dart:convert';
import 'dart:typed_data';

import 'package:crypto_vault/crypto_vault.dart';
import 'package:crypto_vault/src/api/unknown/crypto_vault_rsa_key_codec.dart';
import 'package:flutter_test/flutter_test.dart';

// Made with OpenSSL: a 2048-bit key, and 'Plain Text RSA' encrypted and signed.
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
    'a0ulDF8OpYMy64pAN0a2ljpWVgHGOpR3zFgpQdNFZViLJE/lc34zSUw8IxOU8Jg46Y/4'
    'oQZFdpfgD8qbd6jM/VT1TRNfFlNoayoDu5TJ+jr4eeTYbaNNV3uCPaNvU7blctAyiqL9'
    'QgOSRFcR6KwAOabVg3j3DQJfZMaIUPFZe9ikTUJ1UMg3x5qwPQje+20whCJeLlAFYbJJ'
    'xpj2A47hZ1wsCvN/+ELlAudyR67Bb2fycSjQHF3EPqk8491Qjh2iRcncZvYx0KvuW/t+'
    'JXZOBsQkgazbwFy2o2Vw3u9QvqGAskglvGE53bzkhhGSB9BZ8ZTWc/CuKWz1qKEGN71p'
    '8w==');
final opensslPkcs1 = base64.decode(
    'Ru7eUYLS/RAvRUDdHfl1vCHttW8esUGOLBFPGjUX4ANh+dEX5cW/uDZMX2Ntcg56JhB7'
    'DJIbdJMOWytvUm3aDL03YU0d4MFlqYoBdAZUgEiyQJZj95FyiNm9v4UiCrDnqf3On+zZ'
    'UO69MyMfxH6L9gzby2uJdGVgd6AFJ+Ki95cbFT0dWo5eSrfrSHv98XtC9GlP1CI1o6LR'
    '7fKK3f6jj4vjHC266RuIBJf6+NZ/4hWeTTVAR4HdT2Mqk7K645scBPFINmpazcBwTvwq'
    'V337QdWE/F3WiizFh37qNIhVKNjiaoq3n/wHyUKEH2DnRVXEbXyicpHcMh6C9GBCZSci'
    'eA==');
final opensslPss = base64.decode(
    'H8fFQiFIh123EHeQ5tDiwM7kkT2pVbVg82LMbAW7ekQduPDGE7g7i/fKgN0P/g9duIvz'
    'pPXYfnCZyAfK18HvP3xNGkhRdRJ6Bclh9LZtKmQHB3S2f9kDKRQ20o7tUUfMK8cN5GYe'
    '5uwPfUNBXhxsBo1oszppttWSngVcSyKROP2MNQPpQCzHJTIUZ51UYLTzS+vLbNnD2Gqz'
    't/TsqiBj1avJ0o3KAoitZ3Llm1ISiELg9FYZBc/P1CxZlzLbYyFG2T4yAg7P+GZWLmF8'
    'piHKxgS6htmdLB//JV+Y0k6AdA6lT7Cxc3LVLTdW0X5CJR9jf6lquACE3+FDLHbj9sIu'
    'sw==');
final opensslPkcs1Signature = base64.decode(
    'TmBJLAxmFB6cx0nZGj+lUog6GlTHwNuVLfHbR3TbIGQ/KQPWANFgHh73YFqBBKKC975S'
    '4guVxRmneUbE+pvWSIe7WhsFvewqeWyKunycg7tBUc5iEe2P0MWW/bv1uCoOmxFSyZKx'
    'AJG2B2paCokg105uSWiKcFqb/Xuow8FYRrQNk3BHLpDtJeu1gX0wme+Z4Pof3aQpWPAE'
    'Yx+vAw8SNfZLN4WFUzGbHJqihJolHgteqMPbKXtxutYaHgnQ65+p9NpWSusR960gSPJ6'
    'aO0No5sb98xVtkWRhbqZIjO1oaZvau17NAnHDZQXMRAsCUlMffQPWLGdgKhA7PwIGqnu'
    '4g==');

Matcher throwsCode(CryptoVaultErrorCode code) => throwsA(
      isA<CryptoVaultException>().having((e) => e.code, 'code', code),
    );

void main() {
  final rsa = CryptoVaultRsa();
  final data = utf8.encode('Plain Text RSA');
  late CryptoVaultKeyPair keyPair;

  setUpAll(() async => keyPair = await rsa.generateKey());

  group('OpenSSL interoperability', () {
    test('reads and writes the same DER keys', () {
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

    test('decrypts OAEP and PKCS1 data', () async {
      expect(
        await rsa.decrypt(
          privateKey: opensslPrivateKey,
          encrypted: opensslOaep,
        ),
        data,
      );
      expect(
        await rsa.decrypt(
          privateKey: opensslPrivateKey,
          encrypted: opensslPkcs1,
          padding: CryptoVaultRsaEncryptionPadding.pkcs1,
        ),
        data,
      );
    });

    test('verifies PSS and PKCS1 signatures', () async {
      expect(
        await rsa.verify(
          publicKey: opensslPublicKey,
          data: data,
          signature: opensslPss,
        ),
        true,
      );
      expect(
        await rsa.verify(
          publicKey: opensslPublicKey,
          data: data,
          signature: opensslPkcs1Signature,
          padding: CryptoVaultRsaSignaturePadding.pkcs1,
        ),
        true,
      );
    });

    test('makes the same PKCS1 signature', () async {
      expect(
        await rsa.sign(
          privateKey: opensslPrivateKey,
          data: data,
          padding: CryptoVaultRsaSignaturePadding.pkcs1,
        ),
        opensslPkcs1Signature,
      );
    });
  });

  group('round trip', () {
    for (final padding in CryptoVaultRsaEncryptionPadding.values) {
      test('encrypts with ${padding.name}', () async {
        final encrypted = await rsa.encrypt(
          publicKey: keyPair.publicKeyBytes,
          plainText: data,
          padding: padding,
        );
        expect(encrypted, hasLength(256));
        expect(
          await rsa.decrypt(
            privateKey: keyPair.privateKeyBytes,
            encrypted: encrypted,
            padding: padding,
          ),
          data,
        );
      });
    }

    for (final padding in CryptoVaultRsaSignaturePadding.values) {
      test('signs with ${padding.name}', () async {
        final signature = await rsa.sign(
          privateKey: keyPair.privateKeyBytes,
          data: data,
          padding: padding,
        );

        Future<bool> verify(Uint8List data, Uint8List signature) => rsa.verify(
              publicKey: keyPair.publicKeyBytes,
              data: data,
              signature: signature,
              padding: padding,
            );

        expect(await verify(data, signature), true);
        expect(await verify(utf8.encode('other'), signature), false);
        expect(
            await verify(data, Uint8List.fromList(signature)..[9] ^= 1), false);
        expect(await verify(data, Uint8List(256)), false);
        expect(await verify(data, Uint8List(10)), false);
        expect(
          await verify(data, Uint8List(256)..fillRange(0, 256, 255)),
          false,
        );
      });
    }

    test('encrypts the longest message of each padding', () async {
      for (final (padding, limit) in [
        (CryptoVaultRsaEncryptionPadding.oaepSha256, 190),
        (CryptoVaultRsaEncryptionPadding.pkcs1, 245),
      ]) {
        final message = Uint8List(limit)..fillRange(0, limit, 7);
        final encrypted = await rsa.encrypt(
          publicKey: keyPair.publicKeyBytes,
          plainText: message,
          padding: padding,
        );
        expect(
          await rsa.decrypt(
            privateKey: keyPair.privateKeyBytes,
            encrypted: encrypted,
            padding: padding,
          ),
          message,
        );
        await expectLater(
          rsa.encrypt(
            publicKey: keyPair.publicKeyBytes,
            plainText: Uint8List(limit + 1),
            padding: padding,
          ),
          throwsCode(CryptoVaultErrorCode.invalidArgument),
        );
      }
    });
  });

  group('failures', () {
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
        rsa.sign(privateKey: keyPair.publicKeyBytes, data: data),
        throwsCode(CryptoVaultErrorCode.invalidKey),
      );
    });

    test('fails to decrypt with the wrong key or padding', () async {
      await expectLater(
        rsa.decrypt(
          privateKey: keyPair.privateKeyBytes,
          encrypted: opensslOaep,
        ),
        throwsCode(CryptoVaultErrorCode.unknown),
      );
      await expectLater(
        rsa.decrypt(
          privateKey: opensslPrivateKey,
          encrypted: opensslPkcs1,
        ),
        throwsCode(CryptoVaultErrorCode.unknown),
      );
    });

    test('rejects data of the wrong length', () async {
      await expectLater(
        rsa.decrypt(
          privateKey: keyPair.privateKeyBytes,
          encrypted: Uint8List(255),
        ),
        throwsCode(CryptoVaultErrorCode.invalidArgument),
      );
    });
  });
}
