import 'package:example/data/dto/model/example_log.dart';
import 'package:flutter/material.dart';

/// Longer values are cut to one line until the user asks for more.
const _collapsedLength = 32;

class ResultLineWidget extends StatefulWidget {
  final ResultLine line;

  const ResultLineWidget({super.key, required this.line});

  @override
  State<ResultLineWidget> createState() => _ResultLineWidgetState();
}

class _ResultLineWidgetState extends State<ResultLineWidget> {
  bool _expanded = false;

  void _toggle() => setState(() => _expanded = !_expanded);

  @override
  Widget build(BuildContext context) {
    final line = widget.line;
    final theme = Theme.of(context);
    final isLong = line.value.length > _collapsedLength;
    final length = line.length == null ? '' : ' (${line.length} bytes)';

    return Padding(
      padding: const EdgeInsets.only(bottom: 12),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Text('${line.label}$length', style: theme.textTheme.labelLarge),
          if (isLong && !_expanded)
            GestureDetector(
              onTap: _toggle,
              child: Text(
                line.value,
                maxLines: 1,
                overflow: TextOverflow.ellipsis,
              ),
            )
          else
            SelectableText(line.value),
          if (isLong)
            InkWell(
              onTap: _toggle,
              child: Padding(
                padding: const EdgeInsets.symmetric(vertical: 4),
                child: Text(
                  _expanded ? 'See less' : 'See more',
                  style: TextStyle(color: theme.colorScheme.primary),
                ),
              ),
            ),
        ],
      ),
    );
  }
}
