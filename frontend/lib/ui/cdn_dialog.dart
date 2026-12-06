import 'package:flutter/material.dart';
import '../cfnext.dart';
import 'cfnext_dialog.dart';

class CdnDialog extends StatefulWidget {
  const CdnDialog(
      {super.key,
      required this.name,
      required this.prefix,
      required this.sessions,
      required this.post,
      required this.panels,
      required this.onSaved});
  final String name;
  final List<String> prefix;
  final Map<String, String> sessions;
  final Future<Json> Function(String, Json) post;
  final PanelWorkspace panels;
  final Future<void> Function() onSaved;
  @override
  State<CdnDialog> createState() => _CdnDialogState();
}

class _CdnDialogState extends State<CdnDialog> {
  bool ipv6 = false, throughChain = false, busy = false;
  Json? result;
  int downloadLimit = 3;
  List<Json> rows = const [], errors = const [];
  String? error;
  final selected = <String>{};
  final saved = <String>{};
  @override
  void initState() {
    super.initState();
    throughChain = widget.prefix.isNotEmpty;
  }

  Json get probe {
    final hops = throughChain ? widget.prefix : <String>[];
    return {
      'name': widget.name,
      'prefix': hops,
      'ipv6': ipv6,
      'downloadLimit': downloadLimit,
      'sessions': {
        for (final n in [...hops, widget.name])
          if (throughChain && widget.sessions.containsKey(n))
            n: widget.sessions[n],
      }
    };
  }

  void clearResults() {
    result = null;
    rows = const [];
    errors = const [];
    error = null;
    selected.clear();
    saved.clear();
  }

  Future<void> run(Future<void> Function() action) async {
    setState(() {
      busy = true;
      error = null;
    });
    try {
      await action();
    } catch (e) {
      if (mounted) setState(() => error = e.toString());
    } finally {
      if (mounted) setState(() => busy = false);
    }
  }

  Future<void> scan() => run(() async {
        setState(clearResults);
        final value = await widget.post('/api/nodes/cdn', probe);
        final measured = (value['rows'] as List).cast<Json>().toList();
        final failed = (value['errors'] as List).cast<Json>().toList();
        if (value['port'] is! int || value['fingerprint'] is! String) {
          throw const FormatException('测速响应缺少节点端口或配置指纹');
        }
        if (!mounted) return;
        setState(() {
          result = value;
          rows = measured;
          errors = failed;
          final ips = measured.map((row) => row['ip']).whereType<String>();
          if (ips.isNotEmpty) selected.add(ips.first);
        });
      });
  Future<void> save(String ip) => run(() async {
        await widget.post('/api/nodes/cdn/save',
            {'probe': probe, 'ip': ip, 'fingerprint': result!['fingerprint']});
        if (!mounted) return;
        setState(() => saved.add(ip));
        await widget.onSaved();
      });
  @override
  Widget build(BuildContext context) {
    return PopScope(
        canPop: !busy,
        child: AlertDialog(
          title: Text('CDN 入口优选 · ${widget.name}'),
          content: SizedBox(
              width: 520,
              child: SingleChildScrollView(
                  child: Column(
                      mainAxisSize: MainAxisSize.min,
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                    const Text(
                        '用于已接入 Cloudflare 的 WebSocket 节点。先测 HTTPS 延迟，再通过选定数量的候选和原入口各下载 2 MiB。'),
                    const SizedBox(height: 8),
                    SegmentedButton<bool>(
                        segments: const [
                          ButtonSegment(value: false, label: Text('IPv4')),
                          ButtonSegment(value: true, label: Text('IPv6'))
                        ],
                        selected: {
                          ipv6
                        },
                        onSelectionChanged: busy
                            ? null
                            : (s) => setState(() {
                                  ipv6 = s.single;
                                  clearResults();
                                })),
                    CdnDownloadCount(
                        value: downloadLimit,
                        onChanged: busy
                            ? null
                            : (value) => setState(() {
                                  downloadLimit = value;
                                  clearResults();
                                })),
                    if (widget.prefix.isNotEmpty)
                      CheckboxListTile(
                          contentPadding: EdgeInsets.zero,
                          title: const Text('通过代理链的前置首选节点测试'),
                          subtitle: Text(widget.prefix.join(' → ')),
                          value: throughChain,
                          onChanged: busy
                              ? null
                              : (v) => setState(() {
                                    throughChain = v!;
                                    clearResults();
                                  })),
                    if (busy)
                      const Padding(
                          padding: EdgeInsets.symmetric(vertical: 10),
                          child: LinearProgressIndicator()),
                    if (error != null)
                      SelectableText(error!,
                          style: TextStyle(
                              color: Theme.of(context).colorScheme.error)),
                    if (result case final report?)
                      Text(cdnCandidateCounts(report)),
                    if (result != null &&
                        rows.where((r) => r['ip'] != null).isEmpty)
                      const Text('没有完成下载的 CDN 候选入口。'),
                    for (final row in rows)
                      ListTile(
                          contentPadding: EdgeInsets.zero,
                          leading: row['ip'] == null
                              ? const Icon(Icons.compare_arrows)
                              : Checkbox(
                                  value: selected.contains(row['ip']),
                                  onChanged: busy
                                      ? null
                                      : (v) => setState(() {
                                            if (v!) {
                                              selected.add(row['ip'] as String);
                                            } else {
                                              selected.remove(row['ip']);
                                            }
                                          })),
                          title: Text(row['ip'] as String? ?? '原入口（基线）'),
                          subtitle: Text(
                              "${(row['mbps'] as num).toStringAsFixed(2)} Mbps · ${row['ms']} ms"),
                          trailing: row['ip'] == null
                              ? null
                              : TextButton(
                                  onPressed: busy || saved.contains(row['ip'])
                                      ? null
                                      : () => save(row['ip'] as String),
                                  child: Text(saved.contains(row['ip'])
                                      ? '已存副本'
                                      : '存为节点'))),
                    if (result case final report?) ...[
                      ...cdnLatencyOnly(report),
                      ...cdnDnsErrors(report),
                    ],
                    if (saved.isNotEmpty)
                      const Text('副本已在线路列表中。单跳可直接选择，多跳可在代理链编辑器中替换这一跳。'),
                    if (errors.isNotEmpty)
                      ExpansionTile(
                          title: Text('失败记录（${errors.length}）'),
                          children: [
                            for (final r in errors)
                              ListTile(
                                  dense: true,
                                  title: Text(r['ip'] as String? ?? '原入口'),
                                  subtitle: SelectableText(cdnFailure(r))),
                          ]),
                  ]))),
          actions: [
            TextButton(
                onPressed: busy ? null : () => Navigator.pop(context),
                child: const Text('关闭')),
            if (result != null)
              TextButton(
                  onPressed: busy || selected.isEmpty
                      ? null
                      : () {
                          widget.panels.pendingHost = null;
                          widget.panels.pending = [
                            for (final ip in selected)
                              {
                                'ip': ip,
                                'port': result!['port'],
                                'name': widget.name
                              }
                          ];
                          showDialog<void>(
                              context: context,
                              builder: (_) =>
                                  CfNextDialog(workspace: widget.panels));
                        },
                  child: Text('上报面板（${selected.length}）')),
            FilledButton(
                onPressed: busy ? null : scan,
                child: Text(result == null ? '开始优选' : '重新测试')),
          ],
        ));
  }
}
