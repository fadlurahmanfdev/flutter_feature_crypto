import 'package:example/data/feature_catalog.dart';
import 'package:example/presentation/screen/category_screen.dart';
import 'package:example/presentation/widget/feature_widget.dart';
import 'package:flutter/material.dart';

class HomeScreen extends StatelessWidget {
  const HomeScreen({super.key});

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      appBar: AppBar(title: const Text('Cryptography')),
      body: ListView(
        children: [
          for (final category in featureCatalog)
            ItemFeatureWidget(
              title: category.title,
              desc: category.desc,
              onTap: () => Navigator.of(context).push(
                MaterialPageRoute<void>(
                  builder: (_) => CategoryScreen(category: category),
                ),
              ),
            ),
        ],
      ),
    );
  }
}
