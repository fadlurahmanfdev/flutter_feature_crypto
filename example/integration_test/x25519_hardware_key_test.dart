// Needs an Android 13+ device, or an iPhone with a Secure Enclave:
// flutter test integration_test/x25519_hardware_key_test.dart
import 'package:example/data/dto/model/example_log.dart';
import 'package:example/domain/runner/x25519_runner.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:integration_test/integration_test.dart';

void main() {
  IntegrationTestWidgetsFlutterBinding.ensureInitialized();

  testWidgets('a hardware key and a software key agree', (_) async {
    final out = ExampleLog('x25519');
    await x25519HardwareKeyRunner(out);
    expect(out.valueOf('Decrypted'), 'Passw0rd!');
  });
}
