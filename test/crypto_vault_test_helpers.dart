import 'dart:typed_data';

import 'package:crypto_vault/crypto_vault.dart';
import 'package:flutter_test/flutter_test.dart';

Uint8List hex(String value) => Uint8List.fromList(
      List.generate(
        value.length ~/ 2,
        (i) => int.parse(value.substring(i * 2, i * 2 + 2), radix: 16),
      ),
    );

Matcher throwsCode(CryptoVaultErrorCode code) => throwsA(
      isA<CryptoVaultException>().having((e) => e.code, 'code', code),
    );
