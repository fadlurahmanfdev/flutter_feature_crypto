// Needs a device: Android 15 or newer for OAEP, or an iPhone with a Secure
// Enclave. flutter test integration_test/rsa_hardware_key_test.dart
import 'package:example/data/dto/model/example_log.dart';
import 'package:example/domain/runner/rsa_runner.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:integration_test/integration_test.dart';

void main() {
  IntegrationTestWidgetsFlutterBinding.ensureInitialized();

  testWidgets('RSA-OAEP with a hardware key', (_) async {
    final out = ExampleLog('oaep');
    await rsaOaepHardwareKeyRunner(out);
    expect(out.valueOf('Decrypted'), 'Passw0rd!');
  });

  testWidgets('RSA-PSS with a hardware key', (_) async {
    final out = ExampleLog('pss');
    await rsaPssHardwareKeyRunner(out);
    expect(out.valueOf('Signature verified'), 'true');
  });
}
