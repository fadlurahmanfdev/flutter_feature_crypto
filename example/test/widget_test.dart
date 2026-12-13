import 'package:example/main.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  testWidgets('lists the AES and RSA examples', (tester) async {
    await tester.pumpWidget(const MyApp());

    expect(find.text('AES, software key'), findsOneWidget);
    expect(find.text('AES, key store key'), findsOneWidget);
    expect(find.text('RSA, software key'), findsOneWidget);
    expect(find.text('RSA, key store key'), findsOneWidget);
  });
}
