import 'package:example/data/dto/model/example_log.dart';
import 'package:example/domain/runner/aes_runner.dart';
import 'package:example/domain/runner/ecdh_runner.dart';
import 'package:example/domain/runner/ed25519_runner.dart';
import 'package:example/examples/ec_example.dart';
import 'package:example/examples/hpke_example.dart';
import 'package:example/examples/rsa_example.dart';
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
    expect(
        out.valueOf('Best practice: opens under another record ID'), 'false');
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
    final out = await run(ed25519SoftwareRunner);
    expect(out.valueOf('Flow: signature verified'), 'true');
    expect(out.valueOf('Best practice: accepted'), 'true');
    expect(out.valueOf('Best practice: accepted again (replay)'), 'false');
    expect(
      out.valueOf('Best practice: accepted under another flow label'),
      'false',
    );
    expect(
      out.valueOf('Best practice: accepted with an unknown key ID'),
      'false',
    );
    expect(
      out.valueOf('Best practice: old key accepted after rotation'),
      'false',
    );
    expect(
      out.valueOf('Best practice: new key accepted after rotation'),
      'true',
    );
  });

  for (final entry in {
    'X25519': ecdhX25519SoftwareRunner,
    'P-256': ecdhP256SoftwareRunner,
  }.entries) {
    test('ECDH ${entry.key}', () async {
      final out = await run(entry.value);
      expect(out.valueOf('Flow: keys match'), 'true');
      expect(out.valueOf('Best practice: recipient received'), 'Passw0rd!');
      expect(
        out.valueOf('Best practice: sender opens the reply'),
        'received',
      );
      expect(
        out.valueOf(
          'Best practice: reply opens under the other direction key',
        ),
        'true',
      );
      expect(out.valueOf('Best practice: replay accepted'), 'false');
      expect(
          out.valueOf('Best practice: another flow label accepted'), 'false');
      expect(
        out.valueOf('Best practice: unregistered sender accepted'),
        'false',
      );
      expect(out.valueOf('Best practice: expired challenge accepted'), 'false');
    });
  }

  test('EC signing', () async {
    final out = await run(ecSoftwareExample);
    expect(out.valueOf('Signature verified'), 'true');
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
