part of '../main.dart';

typedef _ServiceCall = Future<Map<String, dynamic>>
    Function(String method, String route, {Map<String, dynamic>? body});

String _localTime(dynamic iso) {
  final value = DateTime.tryParse(iso?.toString() ?? '')?.toLocal();
  if (value == null) return '尚无记录';
  return value.toString().split('.').first;
}

// Match only multiplier tokens. "V1", "TX2" and model numbers are not rates.
double inferredRate(String name) {
  final matches = RegExp(
      r'(?:^|[^a-zA-Z0-9.])[xX×]\s*(\d+(?:\.\d+)?)(?![a-zA-Z0-9.])|(?:^|[^a-zA-Z0-9.])(\d+(?:\.\d+)?)\s*[xX×倍](?![a-zA-Z0-9.])');
  for (final m in matches.allMatches(name)) {
    final v = double.tryParse(m[1] ?? m[2] ?? '');
    if (v != null && v >= 0 && v <= 100) return v;
  }
  return 1;
}

extension _Quality on _HomePageState {
  Future<Map<String, dynamic>> _observed(String kind, String route,
      {Map<String, dynamic>? body}) async {
    if (_foregroundChecks.contains(kind)) throw Exception('同类任务正在进行中');
    if (mounted) _refresh(() => _foregroundChecks.add(kind));
    try {
      return await _request('POST', route, body: body);
    } finally {
      if (mounted) _refresh(() => _foregroundChecks.remove(kind));
    }
  }

  Future<bool> _updateTuning(Map<String, dynamic> change) async {
    try {
      final value =
          await _request('PUT', '/api/tuning', body: {..._tuning, ...change});
      if (!mounted) return false;
      _refresh(() => _tuning = value);
      await _loadState();
      return true;
    } catch (e) {
      if (mounted) {
        ScaffoldMessenger.of(context)
            .showSnackBar(SnackBar(content: Text('未能保存设置 · $e')));
      }
      return false;
    }
  }

  Widget _exitDetails({bool settings = false}) {
    final record = _routing['exit'] as Map? ?? const {};
    final network = const {
          'wifi': 'Wi-Fi',
          'cellular': '蜂窝',
          'ethernet': '有线'
        }[_routing['network']] ??
        '当前网络';
    final strict = _tuning['strictExit'] == true;
    final status = const {
          'verified': '双源一致',
          'conflict': '两个来源返回不同地址',
          'families': '两站地址族不同',
          'unavailable': '核验站暂时不可用',
          'expired': '核验已过期',
          'drift': '出口已偏离本次连接的基准'
        }[record['state']] ??
        '正在核验';
    final good = record['verified'] == true;
    final path = _livePath;
    return Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
      if (_connected) ...[
        Wrap(
            spacing: 10,
            runSpacing: 6,
            crossAxisAlignment: WrapCrossAlignment.center,
            children: [
              _Badge(label: status, color: good ? Tokens.ok : Tokens.warn),
              Text('$network · 固定出口', style: Tokens.hint),
              if (record['maskedIp'] != null)
                Text(record['maskedIp'].toString(), style: Tokens.small),
            ]),
        const SizedBox(height: 6),
        if (path.isNotEmpty)
          Text(path.length > 1
              ? '前置  ${_displayPath(path.take(path.length - 1).join(" → "))}  →  出口  ${_displayPath(path.last)}'
              : '出口  ${_displayPath(path.last)}'),
        Text('最近通过  ${_localTime(record["lastVerified"])}',
            style: Tokens.small),
        if (record['blocked'] == true)
          const Text('严格模式已暂停新的主代理连接，通过双源核验后自动恢复。',
              style: TextStyle(color: Tokens.bad))
        else if (!good && record['state'] != 'checking')
          const Text('保留当前路径，后台将重试核验。', style: Tokens.hint),
      ],
      if (settings)
        SwitchListTile.adaptive(
          contentPadding: EdgeInsets.zero,
          title: const Text('严格核验出口'),
          subtitle: const Text(
              '以本次连接首次双源一致的 IP 为准。切网或核验失败时暂停新建主代理连接，已有连接及直连规则不变。重新连接会建立新基准。',
              style: Tokens.small),
          value: strict,
          onChanged: (on) => _updateTuning({'strictExit': on}),
        ),
    ]);
  }

  Map<String, dynamic> get _rates =>
      Map<String, dynamic>.from(_tuning['rates'] as Map? ?? const {});
  double _nodeRate(String name) =>
      ((_tuning['rates'] as Map?)?[name] as num?)?.toDouble() ??
      inferredRate(name);

  Future<bool> _editRate(String name) async {
    final initial = _rates[name];
    var input = initial?.toString() ?? '';
    String? error;
    final choice = await showDialog<double>(
        context: context,
        builder: (c) => StatefulBuilder(
            builder: (c, set) => AlertDialog(
                    title: const Text('前置流量倍率'),
                    scrollable: true,
                    content: Column(
                        mainAxisSize: MainAxisSize.min,
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: [
                          Text(_displayPath(name)),
                          Text(
                              '自动识别 ×${inferredRate(name)}，无标记按 ×1。调整后，历史估算也按当前倍率显示。',
                              style: Tokens.hint),
                          const SizedBox(height: 12),
                          TextFormField(
                              initialValue: input,
                              onChanged: (v) => input = v,
                              keyboardType:
                                  const TextInputType.numberWithOptions(
                                      decimal: true),
                              decoration: InputDecoration(
                                  labelText: '手动倍率',
                                  hintText: '0 – 100',
                                  prefixText: '× ',
                                  errorText: error)),
                        ]),
                    actions: [
                      TextButton(
                          onPressed: () => Navigator.pop(c),
                          child: const Text('取消')),
                      TextButton(
                          onPressed: () => Navigator.pop(c, -1.0),
                          child: const Text('恢复自动')),
                      FilledButton(
                          onPressed: () {
                            final n = double.tryParse(input.trim());
                            if (n == null || !n.isFinite || n < 0 || n > 100) {
                              set(() => error = '请输入 0 到 100 的数值');
                              return;
                            }
                            Navigator.pop(c, n);
                          },
                          child: const Text('保存')),
                    ])));

    if (!mounted || choice == null) return false;
    final rates = _rates;
    if (choice < 0) {
      rates.remove(name);
    } else {
      rates[name] = choice;
    }
    return _updateTuning({'rates': rates});
  }

  List<Widget> _quotaWarnings() {
    final threshold = (_tuning['quotaPercent'] as num?)?.toInt() ?? 10;
    if (threshold == 0) return const [];
    final low = _savedSubscriptions.where((s) =>
        s.enabled &&
        s.userInfo != null &&
        s.userInfo!.total > 0 &&
        100 * (s.userInfo!.total - s.userInfo!.used) <=
            threshold * s.userInfo!.total);
    if (low.isEmpty) return const [];
    final alerts = low.take(3).map((s) {
      final info = s.userInfo!;
      return '${s.label} 剩余 ${byteLabel(math.max(0, info.total - info.used))}（${((1 - info.progress) * 100).toStringAsFixed(1)}%）';
    });
    return [
      Padding(
          padding: const EdgeInsets.symmetric(vertical: 10),
          child: _Notice(
              kind: _NoticeKind.warn,
              text: '额度提醒 · ${alerts.join("，")}。按最近一次订阅回报，刷新额度可更新。'))
    ];
  }
}

class _CheckStrip extends StatefulWidget {
  const _CheckStrip({required this.request, required this.kinds});
  final _ServiceCall request;
  final Set<String> kinds;
  @override
  State<_CheckStrip> createState() => _CheckStripState();
}

class _CheckStripState extends State<_CheckStrip> {
  Timer? timer;
  final Map<String, Map> rows = {};
  @override
  void initState() {
    super.initState();
    timer = Timer(const Duration(milliseconds: 300), poll);
  }

  @override
  void dispose() {
    timer?.cancel();
    super.dispose();
  }

  Future<void> poll() async {
    try {
      final status = await widget
          .request('GET', '/api/tasks')
          .timeout(const Duration(seconds: 3));
      if (!mounted) return;
      setState(() {
        rows.clear();
        for (final row
            in (status['tasks'] as List? ?? const []).whereType<Map>()) {
          rows[row['kind'].toString()] = row;
        }
      });
    } catch (_) {
      /* An old service may still be draining a request during upgrade. */
    }
    if (mounted) timer = Timer(const Duration(milliseconds: 650), poll);
  }

  Future<void> cancel(Map row) async {
    try {
      final res = await widget
          .request('POST', '/api/tasks/cancel', body: {'id': row['id']});
      if (mounted && res['cancelled'] == true) {
        setState(() => row['cancelled'] = true);
      }
    } catch (_) {
      if (mounted) {
        ScaffoldMessenger.of(context)
            .showSnackBar(const SnackBar(content: Text('未收到取消确认，请稍后重试。')));
      }
    }
  }

  Widget entry(String kind) {
    final row = rows[kind] ?? const {};
    final label = const {
          'speedtest': '测速',
          'diagnose': '诊断',
          'subscription': '订阅'
        }[kind] ??
        '任务';
    final done = (row['done'] as num?)?.toInt() ?? 0;
    final total = (row['total'] as num?)?.toInt() ?? 0;
    final suffix = total > 0
        ? (kind == 'speedtest'
            ? '${byteLabel(done)} / ${byteLabel(total)}'
            : '$done / $total')
        : '';
    final stopping = row['cancelled'] == true;
    return Row(children: [
      Expanded(
          child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              mainAxisSize: MainAxisSize.min,
              children: [
            Text(
                '$label · ${stopping ? "正在取消" : row["stage"] ?? "启动中"}  $suffix',
                maxLines: 1,
                overflow: TextOverflow.ellipsis,
                style: Tokens.small),
            const SizedBox(height: 3),
            LinearProgressIndicator(
                value: total == 0 ? null : (done / total).clamp(0.0, 1.0)),
          ])),
      TextButton(
          onPressed: row['id'] == null || stopping ? null : () => cancel(row),
          child: const Text('取消')),
    ]);
  }

  @override
  Widget build(BuildContext context) => Padding(
      padding: const EdgeInsets.symmetric(horizontal: 16),
      child: Column(
          mainAxisSize: MainAxisSize.min,
          children: widget.kinds.map(entry).toList()));
}
