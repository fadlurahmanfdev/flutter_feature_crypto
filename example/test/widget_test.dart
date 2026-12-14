import 'package:example/main.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  testWidgets('lists the examples of each algorithm', (tester) async {
    await tester.pumpWidget(const MyApp());

    expect(find.text('AES, software key'), findsOneWidget);
    expect(find.text('AES, key store key'), findsOneWidget);
    expect(find.text('RSA, software key'), findsOneWidget);
    expect(find.text('RSA, key store key'), findsOneWidget);
    await tester.scrollUntilVisible(find.text('Ed25519, key store key'), 100);
    expect(find.text('Ed25519, software key'), findsOneWidget);
    await tester.scrollUntilVisible(find.text('HPKE, full flow'), 100);
    expect(find.text('HPKE, full flow'), findsOneWidget);
  });
}
