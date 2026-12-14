import 'package:flutter/material.dart';

class ItemFeatureWidget extends StatelessWidget {
  final String title;
  final String desc;
  final VoidCallback onTap;
  final Widget trailing;

  const ItemFeatureWidget({
    super.key,
    required this.title,
    required this.desc,
    required this.onTap,
    this.trailing = const Icon(Icons.chevron_right),
  });

  @override
  Widget build(BuildContext context) {
    return ListTile(
      leading: const Icon(Icons.developer_mode),
      title: Text(title),
      subtitle: Text(desc),
      trailing: trailing,
      onTap: onTap,
    );
  }
}
