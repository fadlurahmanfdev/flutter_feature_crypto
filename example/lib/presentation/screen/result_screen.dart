import 'package:example/data/dto/model/example_log.dart';
import 'package:example/presentation/widget/result_line_widget.dart';
import 'package:flutter/material.dart';

/// Every value of one demo run.
class ResultScreen extends StatelessWidget {
  final String title;
  final List<ResultLine> lines;
  final String? error;

  const ResultScreen({
    super.key,
    required this.title,
    required this.lines,
    this.error,
  });

  @override
  Widget build(BuildContext context) {
    final error = this.error;
    return Scaffold(
      appBar: AppBar(title: Text(title)),
      // Not a ListView.builder, so an expanded value stays expanded.
      body: SingleChildScrollView(
        padding: const EdgeInsets.all(16),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            for (final line in lines) ResultLineWidget(line: line),
            if (error != null)
              SelectableText(
                error,
                style: TextStyle(color: Theme.of(context).colorScheme.error),
              ),
          ],
        ),
      ),
    );
  }
}
