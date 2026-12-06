import 'package:flutter/material.dart';
import 'probe_book.dart';

class PolicyMembers extends StatelessWidget {
  const PolicyMembers(
      {super.key,
      required this.nodes,
      required this.selected,
      required this.probes,
      required this.speeds,
      this.single = false,
      this.nodeLabels = const {},
      required this.onChanged});
  final ProbeBook probes;
  final SpeedBook speeds;
  final bool single;
  final Map<String, String> nodeLabels;
  final List<String> nodes;
  final List<String> selected;
  final ValueChanged<List<String>> onChanged;

  @override
  Widget build(BuildContext context) {
    return OutlinedButton.icon(
      icon: const Icon(Icons.checklist),
      label: Text(single
          ? (selected.isEmpty
              ? '请选择节点'
              : nodes.contains(selected.single)
                  ? (nodeLabels[selected.single] ?? selected.single)
                  : '节点已不可用：${selected.single}')
          : '选择策略节点（已选 ${selected.length}）'),
      onPressed: () async {
        final draft = selected.toSet();
        final options = {...nodes, ...selected}.toList();
        final result = await showDialog<List<String>>(
          context: context,
          builder: (dialog) => StatefulBuilder(
              builder: (_, refresh) => AlertDialog(
                    title: Text(single ? '选择目标节点' : '选择至少两个节点'),
                    content: SizedBox(
                        width: 420,
                        height: 340,
                        child: ListView.builder(
                          itemCount: options.length,
                          itemBuilder: (_, i) {
                            final n = options[i];
                            final available = nodes.contains(n);
                            final actions = available
                                ? Wrap(children: [
                                    PathProbeButton(
                                        book: probes, hops: [n], title: '测延迟'),
                                    PathSpeedButton(book: speeds, hops: [n]),
                                  ])
                                : const Text('节点已不可用');
                            if (single) {
                              return ListTile(
                                  title: Text(nodeLabels[n] ?? n),
                                  selected: draft.contains(n),
                                  subtitle: actions,
                                  enabled: available,
                                  onTap: available
                                      ? () => Navigator.pop(dialog, [n])
                                      : null);
                            }
                            return Column(
                                crossAxisAlignment: CrossAxisAlignment.start,
                                children: [
                                  CheckboxListTile(
                                      title: Text(nodeLabels[n] ?? n),
                                      value: draft.contains(n),
                                      onChanged: available || draft.contains(n)
                                          ? (checked) => refresh(() {
                                                if (checked!) {
                                                  draft.add(n);
                                                } else {
                                                  draft.remove(n);
                                                }
                                              })
                                          : null),
                                  Padding(
                                      padding: const EdgeInsets.symmetric(
                                          horizontal: 16),
                                      child: actions),
                                ]);
                          },
                        )),
                    actions: [
                      TextButton(
                          onPressed: () => Navigator.pop(dialog),
                          child: const Text('取消')),
                      if (!single)
                        FilledButton(
                            onPressed: draft.length >= 2
                                ? () => Navigator.pop(dialog, draft.toList())
                                : null,
                            child: const Text('确定')),
                    ],
                  )),
        );
        if (result != null && context.mounted) onChanged(result);
      },
    );
  }
}
