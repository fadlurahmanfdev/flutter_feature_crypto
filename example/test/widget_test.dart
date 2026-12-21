import 'package:crypto_vault/crypto_vault.dart';
import 'package:example/data/dto/model/feature_model.dart';
import 'package:example/data/feature_catalog.dart';
import 'package:example/main.dart';
import 'package:example/presentation/screen/category_screen.dart';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  testWidgets('each category opens its sub features', (tester) async {
    await tester.pumpWidget(const MyApp());

    expect(
      featureCatalog.map((category) => category.title),
      [
        'AES',
        'RSA',
        'Ed25519',
        'X25519',
        'P-256 key agreement',
        'EC P-256 signing',
        'HPKE',
      ],
    );
    for (final category in featureCatalog) {
      await tester.scrollUntilVisible(find.text(category.title), 100);
      await tester.tap(find.text(category.title));
      await tester.pumpAndSettle();

      for (final feature in category.features) {
        expect(find.text(feature.title), findsOneWidget);
      }

      await tester.pageBack();
      await tester.pumpAndSettle();
    }
  });

  testWidgets('shows every value, and the error after them', (tester) async {
    final key = 'k' * 100;
    await tester.pumpWidget(
      MaterialApp(
        home: CategoryScreen(
          category: CategoryModel(
            title: 'Demo',
            desc: '',
            features: [
              FeatureModel(
                title: 'Fails',
                desc: '',
                run: (out) async {
                  out.text('Plain text', 'short');
                  out.text('Private key', key);
                  throw const CryptoVaultException(
                    code: CryptoVaultErrorCode.keyNotFound,
                    message: 'No key here',
                  );
                },
              ),
            ],
          ),
        ),
      ),
    );

    await tester.tap(find.text('Fails'));
    await tester.pumpAndSettle();
    expect(find.text('short'), findsOneWidget);
    expect(find.textContaining('No key here'), findsOneWidget);
    // Only the long value can be expanded.
    expect(find.text('See more'), findsOneWidget);
    expect(tester.widget<Text>(find.text(key)).maxLines, 1);

    await tester.tap(find.text('See more'));
    await tester.pumpAndSettle();
    expect(find.widgetWithText(SelectableText, key), findsOneWidget);

    await tester.tap(find.text('See less'));
    await tester.pumpAndSettle();
    expect(find.text('See more'), findsOneWidget);
  });
}
