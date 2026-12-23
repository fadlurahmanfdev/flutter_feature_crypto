// Needs an Android 12+ device with StrongBox, or an iPhone with a Secure
// Enclave: flutter test integration_test/ecdh_hardware_key_test.dart
import 'package:example/data/dto/model/example_log.dart';
import 'package:example/domain/runner/ecdh_runner.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:integration_test/integration_test.dart';

void main() {
  IntegrationTestWidgetsFlutterBinding.ensureInitialized();

  testWidgets('a hardware key and a software key agree', (_) async {
    final out = ExampleLog('ecdh');
    await ecdhHardwareKeyRunner(out);
    expect(out.valueOf('Decrypted'), 'Passw0rd!');
  });
}
