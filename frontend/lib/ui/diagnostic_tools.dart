part of '../main.dart';

extension _Tools56 on _HomePageState {
  Future<void> _compareNode(String name) async {
    final exit = _homeProbeHops.lastOrNull;
    final path = exit == null || exit == name ? <String>[name] : [name, exit];
    final sessions = _chainSessions?[_chainName] ?? const {};
    await showDialog<void>(
        context: context,
        builder: (_) => _Segments(
            request: _request,
            hops: path,
            display: _displayPath,
            sessions: sessions));
    if (mounted) await _loadProbes().catchError((_) {});
  }

  Future<void> _openReplay() => showDialog<void>(
      context: context, builder: (_) => _ReplayView(request: _request));
}

class _Segments extends StatefulWidget {
  const _Segments(
      {required this.request,
      required this.hops,
      required this.sessions,
      required this.display});
  final List<String> hops;
  final Map<String, String> sessions;
  final _ServiceCall request;
  final String Function(String) display;
  @override
  State<_Segments> createState() => _SegmentsState();
}

class _SegmentsState extends State<_Segments> {
  final results = <int, (bool, String)>{};
  int current = -1;
  bool cancelled = false;
  static const labels = ['入口握手 / 转发应答', '独立出口访问测速站', '作为前置接通出口节点', '整链访问测速站'];
  Future<void> run() async {
    if (current >= 0) return;
    results.clear();
    cancelled = false;
    for (final step in List.generate(widget.hops.length * 2, (n) => n)) {
      if (cancelled || !mounted) break;
      setState(() => current = step);
      final path = widget.hops.take(step < 2 ? 1 : 2).toList();
      try {
        final handshake = step.isEven;
        final data = await widget.request('POST',
            handshake ? '/api/nodes/chain/stage' : '/api/nodes/chain/probe',
            body: handshake
                ? {
                    'prefix': path.take(path.length - 1).toList(),
                    'candidates': [path.last],
                    'sessions': {
                      for (final name in path)
                        if (widget.sessions.containsKey(name))
                          name: widget.sessions[name]
                    },
                  }
                : {'hops': path});
        if (!mounted || cancelled) break;
        final row =
            handshake ? (data['candidates'] as List).first as Map : data;
        final delay = row[handshake ? 'ms' : 'delay'];
        final retry = row['primaryTarget'] != null;
        results[step] = delay is num
            ? (
                true,
                handshake
                    ? '${row["phase"] ?? "应答"} · $delay ms'
                    : '${retry ? "备用站 · " : ""}首次 $delay ms · ${row["warmDelay"] is num ? "复用 ${row["warmDelay"]} ms" : "复用未通过"}'
              )
            : (
                false,
                '${retry ? "两站均未通过 · " : ""}${row["failureStage"] ?? (handshake ? "握手或转发应答失败" : "路径未通过")}'
              );
      } catch (_) {
        if (!cancelled) results[step] = (false, '请求未完成');
      }
    }
    if (mounted) setState(() => current = -1);
  }

  @override
  Widget build(BuildContext context) => AlertDialog(
        title: const Text('分段诊断'),
        scrollable: true,
        content: SizedBox(
            width: 480,
            child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                mainAxisSize: MainAxisSize.min,
                children: [
                  Text(widget.display(widget.hops.join(' → ')),
                      style: Tokens.hint),
                  const SizedBox(height: 8),
                  Text(
                      widget.hops.length == 2
                          ? '逐项建立临时连接，不改变当前选路。后两项只使用以上两跳，不带备用。'
                          : '当前节点就是出口或尚未选择出口。选择另一个出口后可以比较前置能力。',
                      style: Tokens.small),
                  for (var i = 0; i < widget.hops.length * 2; i++)
                    ListTile(
                      contentPadding: EdgeInsets.zero,
                      dense: true,
                      leading: Icon(
                          results[i] == null
                              ? Icons.circle_outlined
                              : results[i]!.$1
                                  ? Icons.check_circle
                                  : Icons.info_outline,
                          color: results[i] == null
                              ? Tokens.idle
                              : results[i]!.$1
                                  ? Tokens.ok
                                  : Tokens.warn),
                      title: Text(labels[i]),
                      subtitle: Text(
                          results[i]?.$2 ?? (i == current ? '正在测试…' : '待测')),
                    ),
                  if (results[1]?.$1 == false && results[3]?.$1 == true)
                    const Text('此节点独立访问测速站未通过，但能作为前置转发。可以保留它的前置资格。',
                        style: TextStyle(color: Tokens.ok)),
                  if (results[2]?.$1 == true && results[3]?.$1 == false)
                    const Text('前置已接通下一跳。请结合出口与目标站结果检查整链。', style: Tokens.hint),
                  if (current >= 0)
                    LinearProgressIndicator(
                        value: results.length / (widget.hops.length * 2)),
                ])),
        actions: [
          TextButton(
              onPressed: () => Navigator.pop(context), child: const Text('关闭')),
          if (current >= 0)
            TextButton(
                onPressed:
                    cancelled ? null : () => setState(() => cancelled = true),
                child: Text(cancelled ? '正在结束当前项' : '停止后续测试'))
          else
            FilledButton(
                onPressed: run, child: Text(results.isEmpty ? '开始测试' : '重新测试'))
        ],
      );
}

class _ReplayView extends StatefulWidget {
  const _ReplayView({required this.request});
  final _ServiceCall request;
  @override
  State<_ReplayView> createState() => _ReplayViewState();
}

class _ReplayViewState extends State<_ReplayView> {
  List<Map> reports = [];
  bool busy = false;
  String? message;
  int selected = 0;
  @override
  void initState() {
    super.initState();
    reload();
  }

  Future<void> reload() async {
    setState(() {
      busy = true;
      message = null;
    });
    try {
      final data = await widget.request('GET', '/api/diagnostics/replay');
      if (!mounted) return;
      setState(() {
        selected = 0;
        reports =
            (data['captures'] as List? ?? const []).whereType<Map>().toList();
        if (data['writeFailed'] == true) message = '回放写入失败，正在显示内存中的记录。';
      });
    } catch (_) {
      if (mounted) setState(() => message = '暂时无法读取本地回放。');
    } finally {
      if (mounted) setState(() => busy = false);
    }
  }

  Future<void> export(bool copy) async {
    final text = const JsonEncoder.withIndent('  ').convert(
        {'format': 'SmartVPN-diagnostics-1', 'capture': reports[selected]});
    try {
      if (copy) {
        await Clipboard.setData(ClipboardData(text: text));
      } else if (Platform.isAndroid) {
        if (await const MethodChannel('smartvpn/host')
                .invokeMethod<bool>('saveReplay', text) !=
            true) {
          return;
        }
      } else {
        final path = await const MethodChannel('smartvpn/lifecycle')
            .invokeMethod<String>('saveReplayPath');
        if (path == null || !path.toLowerCase().endsWith('.json')) return;
        final file = File(path);
        await file.writeAsString(text, flush: true);
        if (await file.readAsString() != text) {
          throw const FileSystemException();
        }
      }
      if (mounted) setState(() => message = copy ? '脱敏报告已复制' : '脱敏报告已导出');
    } catch (_) {
      if (mounted) setState(() => message = '操作失败，请检查可用空间和保存位置。');
    }
  }

  String stamp(Map item) =>
      DateTime.fromMillisecondsSinceEpoch(item['at'] as int)
          .toString()
          .substring(5, 19);
  Widget details(Map report) {
    final cause = const {
          'local': '本地服务或隧道',
          'network': '底层网络变化',
          'proxy': '代理节点建连',
          'front': '前置路径',
          'exit': '出口或末跳',
          'target': '目标服务'
        }[report['cause']] ??
        '原因未确定';
    final confidence = const {
          'high': '高',
          'medium': '中',
          'low': '低'
        }[report['confidence']] ??
        '低';
    final rows = (report['samples'] as List).whereType<Map>().toList();
    String offset(Map p) {
      final value = ((p['at'] as int) - (report['at'] as int)) ~/ 1000;
      return '${value > 0 ? "+" : ""}${value}s';
    }

    return Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
      Wrap(spacing: 6, children: [
        for (final (index, item) in reports.indexed)
          ChoiceChip(
              label: Text(stamp(item)),
              selected: index == selected,
              onSelected: (_) => setState(() => selected = index))
      ]),
      const Divider(height: 24),
      Text(
          '${_incidentLabel(report["incident"])}${report["os"] == null ? "" : " · ${report["os"]}"}',
          style: Tokens.hint),
      Text('可能位置  $cause   ·   置信度 $confidence'),
      if (report['complete'] != true)
        const Text('后续采样尚未完成或服务已停止。可稍后刷新。', style: Tokens.small),
      if (rows.isNotEmpty) ...[
        const SizedBox(height: 10),
        Text(
            '${offset(rows.first)} 至 ${offset(rows.last)}  ·  ${rows.length} 个样本',
            style: Tokens.small),
        const Text('青色上传　绿色下载　竖线为触发时间', style: Tokens.small),
        const SizedBox(height: 8),
        SizedBox(
            height: 104,
            width: double.infinity,
            child: CustomPaint(painter: _RatePlot(rows, report['at'] as int))),
        ExpansionTile(
            title: const Text('逐点记录'),
            tilePadding: EdgeInsets.zero,
            children: [
              for (final row in rows)
                ListTile(
                    contentPadding: EdgeInsets.zero,
                    dense: true,
                    title: Text(
                        '${offset(row)}  ↑ ${rateLabel(row["up"])}  ↓ ${rateLabel(row["down"])}'),
                    subtitle: Text([
                      '${row["connections"]} 连接',
                      if (row["memoryKib"] != null)
                        '内存 ${byteLabel((row["memoryKib"] as int) * 1024)}',
                      if (row['latencyMs'] != null) '巡检 ${row["latencyMs"]} ms',
                      if (row['failed'] == true) '探测失败',
                      if (row['failedHop'] != null) '第 ${row["failedHop"]} 跳',
                      if (row['networkChange'] == true) '网络变更',
                      if (row['switched'] == true) '切换路径',
                      if (row['exitDrift'] == true) '出口变化',
                    ].join(' · '))),
            ]),
      ] else
        const Text('触发时没有可用的流量样本。', style: Tokens.hint),
    ]);
  }

  @override
  Widget build(BuildContext context) => AlertDialog(
        title: const Text('故障回放'),
        scrollable: true,
        content: SizedBox(
            width: 580,
            child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                mainAxisSize: MainAxisSize.min,
                children: [
                  const Text(
                      '保存最近 8 份回放，范围为事件前后各 60 秒。仅导出所选事件的时间、分类和统计数值，不包含节点、IP、目标或订阅。',
                      style: Tokens.small),
                  if (busy) const LinearProgressIndicator(),
                  if (message != null) Text(message!, style: Tokens.hint),
                  if (!busy && reports.isEmpty)
                    const Padding(
                        padding: EdgeInsets.symmetric(vertical: 16),
                        child: Text('暂无故障回放。')),
                  if (reports.isNotEmpty) details(reports[selected]),
                ])),
        actions: [
          TextButton(onPressed: busy ? null : reload, child: const Text('刷新')),
          if (reports.isNotEmpty) ...[
            TextButton(
                onPressed: () => export(true), child: const Text('复制报告')),
            TextButton(
                onPressed: () => export(false), child: const Text('导出 JSON')),
          ],
          FilledButton(
              onPressed: () => Navigator.pop(context), child: const Text('完成')),
        ],
      );
}

class _RatePlot extends CustomPainter {
  _RatePlot(this.samples, this.at);
  final List<Map> samples;
  final int at;
  @override
  void paint(Canvas canvas, Size size) {
    final p = Paint()
      ..strokeWidth = 1
      ..color = Tokens.idle
      ..style = PaintingStyle.stroke;
    canvas.drawLine(
        Offset(size.width / 2, 0), Offset(size.width / 2, size.height), p);
    final max = samples.fold<int>(
        1, (m, r) => math.max(m, math.max(r['up'] as int, r['down'] as int)));
    for (final axis in ['up', 'down']) {
      final path = Path();
      for (final (i, row) in samples.indexed) {
        final x = (((row['at'] as int) - at) / 120000 + 0.5) * size.width;
        final y = size.height * (1 - (row[axis] as int) / max);
        if (i == 0) {
          path.moveTo(x, y);
        } else {
          path.lineTo(x, y);
        }
        if (row['switched'] == true) {
          canvas.drawCircle(Offset(x, y), 3, Paint()..color = Tokens.warn);
        }
      }
      canvas.drawPath(
          path,
          p
            ..color = axis == 'up' ? Tokens.cyan : Tokens.ok
            ..strokeWidth = 2);
    }
  }

  @override
  bool shouldRepaint(_RatePlot old) =>
      old.at != at || old.samples.length != samples.length;
}
