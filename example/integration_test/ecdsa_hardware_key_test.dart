// Needs an Android device with StrongBox, or an iPhone with a Secure Enclave:
// flutter test integration_test/ecdsa_hardware_key_test.dart
import 'package:example/data/dto/model/example_log.dart';
import 'package:example/domain/runner/ecdsa_runner.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:integration_test/integration_test.dart';

void main() {
  IntegrationTestWidgetsFlutterBinding.ensureInitialized();

  testWidgets('signs with a hardware key', (_) async {
    final out = ExampleLog('ecdsa');
    await ecdsaHardwareKeyRunner(out);
    expect(out.valueOf('Signature verified'), 'true');
  });
}
