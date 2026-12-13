import 'package:example/main.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  testWidgets('lists both AES examples', (tester) async {
    await tester.pumpWidget(const MyApp());

    expect(find.text('AES, software key'), findsOneWidget);
    expect(find.text('AES, key store key'), findsOneWidget);
  });
}
