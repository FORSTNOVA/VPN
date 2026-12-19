import 'package:flutter/material.dart';

typedef StageRequest = Future<Map<String, dynamic>> Function(
    Map<String, dynamic>);

class HopTrace extends StatefulWidget {
  const HopTrace(
      {super.key,
      required this.hops,
      required this.backups,
      required this.sessions,
      required this.request});
  final List<String> hops;
  final Map<String, List<String>> backups;
  final Map<String, String> sessions;
  final StageRequest request;

  @override
  State<HopTrace> createState() => _HopTraceState();
}

class _HopTraceState extends State<HopTrace> {
  final results = <Map<String, dynamic>>[];
  final prefix = <String>[];
  bool stopped = false;

  @override
  void initState() {
    super.initState();
    run();
  }

  Future<void> run() async {
    for (final name in widget.hops) {
      final candidates = [name, ...?widget.backups[name]];
      final names = {...prefix, ...candidates};
      try {
        final row = await widget.request({
          'prefix': List.of(prefix),
          'candidates': candidates,
          'sessions': {
            for (final e in widget.sessions.entries)
              if (names.contains(e.key)) e.key: e.value
          },
        });
        if (!mounted || ModalRoute.of(context)?.isCurrent == false) return;
        final selected = row['selected'] as Map?;
        setState(() {
          results.add(row);
          if (selected == null) {
            stopped = true;
          } else {
            prefix.add(selected['name'] as String);
          }
        });
        if (stopped) return;
      } on Exception catch (e) {
        if (!mounted) return;
        setState(() {
          results.add({'error': e.toString()});
          stopped = true;
        });
        return;
      }
    }
  }

  @override
  Widget build(BuildContext context) => AlertDialog(
        title: const Text('逐跳连接检测'),
        scrollable: true,
        content: SizedBox(
            width: 470,
            child:
                Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
              const Text('逐跳检测验证握手或转发。要检查节点能否独立访问测速站，请点「测单节点」。'),
              const Text('耗时包含前置路径。多候选跳会选择本次成功且响应最快的节点继续。'),
              for (var i = 0; i < widget.hops.length; i++) ...[
                const Divider(),
                Text(
                    '第 ${i + 1} 跳 · ${i == 0 ? "本机" : prefix.length >= i ? prefix[i - 1] : widget.hops[i - 1]} → ${prefix.length > i ? prefix[i] : widget.hops[i]}'),
                if (i >= results.length)
                  Text(stopped
                      ? '未测 · 前置路径失败'
                      : i == results.length
                          ? '检测中…'
                          : '等待前置路径')
                else if (results[i]['error'] != null)
                  Text('检测请求失败 · ${results[i]['error']}')
                else
                  for (final row in results[i]['candidates'] as List)
                    Text(row['error'] == null
                        ? "${row['name']} · ${row['ms']} ms · ${row['phase']}"
                        : "${row['name']} · 失败 · ${row['error']}"),
              ]
            ])),
        actions: [
          TextButton(
              onPressed: () => Navigator.pop(context), child: const Text('关闭'))
        ],
      );
}
