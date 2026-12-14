import 'package:example/examples/ec_example.dart';
import 'package:example/examples/hpke_example.dart';
import 'package:example/examples/x25519_example.dart';
import 'package:flutter_test/flutter_test.dart';

/// The software key examples are pure Dart, so they run without a device.
void main() {
  test('HPKE full flow is real HPKE', () async {
    final result = await hpkeFullFlowExample();
    expect(result, contains('Shared secrets match: true'));
    expect(result, contains('AES keys match: true'));
    expect(result, contains('CryptoVaultHpke decrypted: Passw0rd!'));
  });

  test('X25519', () async {
    final result = await x25519SoftwareExample();
    expect(result, contains('Keys match: true'));
    expect(result, contains('Decrypted: Passw0rd!'));
  });

  test('EC', () async {
    final result = await ecSoftwareExample();
    expect(result, contains('Signature verified: true'));
    expect(result, contains('Derived keys match: true'));
  });
}
