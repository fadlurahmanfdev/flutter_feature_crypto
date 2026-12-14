import 'dart:developer';

import 'package:crypto_vault/crypto_vault.dart';
import 'package:example/data/dto/model/example_log.dart';
import 'package:example/data/dto/model/feature_model.dart';
import 'package:example/presentation/screen/result_screen.dart';
import 'package:example/presentation/widget/feature_widget.dart';
import 'package:flutter/material.dart';

class CategoryScreen extends StatefulWidget {
  final CategoryModel category;

  const CategoryScreen({super.key, required this.category});

  @override
  State<CategoryScreen> createState() => _CategoryScreenState();
}

class _CategoryScreenState extends State<CategoryScreen> {
  /// The demo that is running, so a slow one cannot be started twice.
  FeatureModel? _running;

  Future<void> _run(FeatureModel feature) async {
    if (_running != null) return;
    setState(() => _running = feature);

    final out = ExampleLog('${widget.category.title} ${feature.title}');
    String? error;
    try {
      await feature.run(out);
    } on CryptoVaultException catch (e) {
      error = e.toString();
    } on UnimplementedError catch (e) {
      error = 'Not implemented: ${e.message}';
    }
    if (error != null) log('${out.name} | $error');
    if (!mounted) return;
    setState(() => _running = null);
    // The values recorded before an error are shown too.
    await Navigator.of(context).push(
      MaterialPageRoute<void>(
        builder: (_) => ResultScreen(
          title: '${widget.category.title} · ${feature.title}',
          lines: out.lines,
          error: error,
        ),
      ),
    );
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      appBar: AppBar(title: Text(widget.category.title)),
      body: ListView(
        children: [
          for (final feature in widget.category.features)
            ItemFeatureWidget(
              title: feature.title,
              desc: feature.desc,
              trailing: feature == _running
                  ? const SizedBox.square(
                      dimension: 20,
                      child: CircularProgressIndicator(strokeWidth: 2),
                    )
                  : const Icon(Icons.play_arrow),
              onTap: () => _run(feature),
            ),
        ],
      ),
    );
  }
}
