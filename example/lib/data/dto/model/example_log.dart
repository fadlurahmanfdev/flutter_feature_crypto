import 'dart:convert';
import 'dart:developer';

/// One value of a demo, such as a key or a signature.
class ResultLine {
  final String label;
  final String value;

  /// Length in bytes, for values that are binary (shown as base64).
  final int? length;

  const ResultLine(this.label, this.value, {this.length});
}

/// Collects every value of a demo, for the screen and the debug log.
///
/// Keys and secrets are recorded on purpose: this is an example app with
/// throwaway keys. Never log them in a real app.
class ExampleLog {
  final String name;
  final List<ResultLine> lines = [];

  ExampleLog(this.name);

  void text(String label, Object value) => _add(ResultLine(label, '$value'));

  void bytes(String label, List<int> value) {
    _add(ResultLine(label, base64.encode(value), length: value.length));
  }

  /// The value of the line with this [label].
  String valueOf(String label) =>
      lines.firstWhere((line) => line.label == label).value;

  void _add(ResultLine line) {
    lines.add(line);
    final length = line.length == null ? '' : ' (${line.length} bytes)';
    log('$name | ${line.label}$length: ${line.value}');
  }
}
