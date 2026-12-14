import 'package:example/data/dto/model/example_log.dart';

/// One demo: [run] does the work and records every value in the log.
class FeatureModel {
  final String title;
  final String desc;
  final Future<void> Function(ExampleLog out) run;

  const FeatureModel({
    required this.title,
    required this.desc,
    required this.run,
  });
}

/// The demos of one algorithm.
class CategoryModel {
  final String title;
  final String desc;
  final List<FeatureModel> features;

  const CategoryModel({
    required this.title,
    required this.desc,
    required this.features,
  });
}
