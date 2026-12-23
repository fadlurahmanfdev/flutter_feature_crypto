import 'package:example/data/dto/model/example_log.dart';
import 'package:example/domain/runner/aes_runner.dart';
import 'package:example/domain/runner/ecdh_runner.dart';
import 'package:example/domain/runner/ed25519_runner.dart';
import 'package:example/domain/runner/rsa_runner.dart';
import 'package:example/domain/runner/x25519_runner.dart';
import 'package:example/domain/runner/ecdsa_runner.dart';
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
    expect(out.valueOf('Decrypted'), 'Passw0rd!');
    expect(out.valueOf('Opens under another record ID'), 'false');
  });

  test('RSA-OAEP', () async {
    final out = await run(rsaOaepRunner);
    expect(out.valueOf('Decrypted'), 'Passw0rd!');
  });

  test('RSA-PSS', () async {
    final out = await run(rsaPssRunner);
    expect(out.valueOf('Signature verified'), 'true');
  });

  test('Ed25519', () async {
    final out = await run(ed25519SoftwareRunner);
    expect(out.valueOf('Signature verified'), 'true');
    expect(out.valueOf('Verified with another content'), 'false');
  });

  test('X25519', () async {
    final out = await run(x25519SoftwareRunner);
    expect(out.valueOf('Decrypted'), 'Passw0rd!');
  });

  test('ECDH', () async {
    final out = await run(ecdhSoftwareRunner);
    expect(out.valueOf('Decrypted'), 'Passw0rd!');
  });

  test('ECDSA', () async {
    final out = await run(ecdsaSoftwareRunner);
    expect(out.valueOf('Signature verified'), 'true');
  });

  // HPKE runs in the native libraries, so its runner is tested on a device in
  // integration_test/hpke_test.dart and not here.
}
