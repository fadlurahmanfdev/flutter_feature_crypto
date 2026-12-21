import 'package:example/data/dto/model/example_log.dart';
import 'package:example/domain/runner/aes_runner.dart';
import 'package:example/examples/ec_example.dart';
import 'package:example/examples/ed25519_example.dart';
import 'package:example/examples/hpke_example.dart';
import 'package:example/examples/rsa_example.dart';
import 'package:example/examples/x25519_example.dart';
import 'package:flutter_test/flutter_test.dart';

Future<ExampleLog> run(Future<void> Function(ExampleLog) example) async {
  final out = ExampleLog('test');
  await example(out);
  return out;
}

/// The software key examples are pure Dart, so they run without a device.
void main() {
  test('AES', () async {
    final out = await run(aesSoftwareRunner);
    expect(out.valueOf('Flow: decrypted'), 'Passw0rd!');
    expect(out.valueOf('Best practice: decrypted'), 'Passw0rd!');
    expect(out.valueOf('Best practice: opens under another record ID'), 'false');
    expect(out.valueOf('Best practice: new payload key ID'), '2');
    expect(
      out.valueOf('Best practice: old payload opens after rotation'),
      'Passw0rd!',
    );
  });

  test('RSA', () async {
    final out = await run(rsaSoftwareExample);
    expect(out.valueOf('Decrypted'), 'Passw0rd!');
    expect(out.valueOf('Signature verified'), 'true');
  });

  test('Ed25519', () async {
    final out = await run(ed25519SoftwareExample);
    expect(out.valueOf('Signature verified'), 'true');
  });

  test('X25519', () async {
    final out = await run(x25519SoftwareExample);
    expect(
      out.valueOf('Alice shared secret'),
      out.valueOf('Bob shared secret'),
    );
    expect(out.valueOf('Keys match'), 'true');
    expect(out.valueOf('Decrypted'), 'Passw0rd!');
  });

  test('EC', () async {
    final out = await run(ecSoftwareExample);
    expect(out.valueOf('Signature verified'), 'true');
    expect(out.valueOf('Decrypted by Bob'), 'Passw0rd!');
    expect(out.valueOf('Keys match'), 'true');
  });

  test('HPKE full flow is real HPKE', () async {
    final out = await run(hpkeFullFlowExample);
    expect(out.valueOf('2. Shared secrets match'), 'true');
    expect(out.valueOf('5. AES keys match'), 'true');
    expect(out.valueOf('6. CryptoVaultHpke decrypted'), 'Passw0rd!');
  });

  test('HPKE X25519', () async {
    final out = await run(hpkeX25519Example);
    expect(out.valueOf('Decrypted'), 'Passw0rd!');
  });
}
