part of '../main.dart';

class NodeUsage {
  NodeUsage(this.name, this.editable);
  final String name;
  final bool editable;
  int up = 0, down = 0;
  final exits = <String>{};
  int get bytes => up + down;

  static List<NodeUsage> aggregate(List rows) {
    final byName = <String, NodeUsage>{};
    for (final row in rows.whereType<Map>()) {
      final path = (row['chain'] ?? '').toString().split(' → ');
      final key = path.first.trim();
      final unknown = const {
        '',
        'SmartVPN',
        'SmartVPNChain',
        'SmartVPNAuto',
        'SmartVPNFallback'
      }.contains(key);
      final direct = key == 'DIRECT' || key == 'REJECT';
      final item = byName.putIfAbsent(
          key,
          () => NodeUsage(
              unknown
                  ? '未区分前置'
                  : direct
                      ? '直连 / 规则处理'
                      : key,
              !unknown && !direct));
      item.up += (row['upload'] as num?)?.toInt() ?? 0;
      item.down += (row['download'] as num?)?.toInt() ?? 0;
      if (path.length > 1) item.exits.add(path.last);
    }
    return byName.values.toList()..sort((a, b) => b.bytes.compareTo(a.bytes));
  }
}

extension _LedgerTools on _HomePageState {
  Future<void> _openLedger(bool storage) async {
    final date = formatTrafficHistoryDate(
        period: _historyPeriod, date: _historyDate, hour: _historyHour);
    final changed = await showDialog<bool>(
        context: context,
        barrierDismissible: false,
        builder: (_) => _LedgerDialog(
            request: _request,
            storage: storage,
            connected: () => _connected,
            date: date,
            period: _historyPeriod.wireName,
            display: _displayPath,
            rate: _nodeRate,
            edit: _editRate,
            threshold: (_tuning['quotaPercent'] as num?)?.toInt() ?? 10,
            saveThreshold: (n) => _updateTuning({'quotaPercent': n})));
    if (mounted && changed == true) await _loadTrafficHistory();
  }
}

class _LedgerDialog extends StatefulWidget {
  const _LedgerDialog(
      {required this.storage,
      required this.request,
      required this.connected,
      required this.date,
      required this.period,
      required this.display,
      required this.rate,
      required this.edit,
      required this.threshold,
      required this.saveThreshold});
  final _ServiceCall request;
  final bool storage;
  final bool Function() connected;
  final String date, period;
  final String Function(String) display;
  final double Function(String) rate;
  final Future<bool> Function(String) edit;
  final int threshold;
  final Future<bool> Function(int) saveThreshold;
  @override
  State<_LedgerDialog> createState() => _LedgerDialogState();
}

class _LedgerDialogState extends State<_LedgerDialog> {
  late int threshold = widget.threshold;
  int days = 30;
  bool busy = false, changed = false;
  String? error, success;
  Map<String, dynamic>? data;
  int value(String k) => (data?[k] as num?)?.toInt() ?? 0;
  @override
  void initState() {
    super.initState();
    load();
  }

  Future<void> load([Map<String, dynamic>? params]) async {
    if (busy) return;
    setState(() {
      busy = true;
      error = null;
      success = null;
    });
    try {
      final url = widget.storage
          ? '/api/traffic/storage'
          : '/api/traffic/usage?period=${widget.period}&date=${widget.date}';
      final response = await widget
          .request(params == null ? 'GET' : 'POST', url, body: params);
      if (!mounted) return;
      setState(() {
        data = response;
        if (params == null && value('days') > 0) days = value('days');
        if (params != null) {
          changed = true;
          success = params['compact'] == true
              ? '已压缩数据库'
              : '已整理 ${value("removed")} 条连接明细，应用及线路流量总量保留。';
        }
      });
    } catch (e) {
      if (mounted) setState(() => error = '$e');
    } finally {
      if (mounted) setState(() => busy = false);
    }
  }

  Future<void> confirm(
      {bool once = false, bool compact = false, bool disable = false}) async {
    final choice = await showDialog<bool>(
        context: context,
        builder: (c) => AlertDialog(
                title: Text(compact
                    ? '压缩数据库'
                    : disable
                        ? '停止自动归档'
                        : once
                            ? '仅整理这一次'
                            : '启用每日整理'),
                scrollable: true,
                content: Text(compact
                    ? '回收数据库内部可复用空间。整理期间请保持断开并预留至少一个数据库大小的空闲空间。'
                    : disable
                        ? '后续保留全部明细。已归档的明细无法恢复。'
                        : '只保留含今天在内最近 $days 天的连接明细。更早记录保留小时、应用和线路用量，目标地址和逐条连接记录将永久删除。${once ? "本次不会更改自动整理设置。" : "保存后立即整理，随后每天自动执行。"}'),
                actions: [
                  TextButton(
                      onPressed: () => Navigator.pop(c),
                      child: const Text('取消')),
                  FilledButton(
                      onPressed: () => Navigator.pop(c, true),
                      child: const Text('确认'))
                ]));
    if (!mounted || choice != true) return;
    if (compact && widget.connected()) {
      setState(() => error = '请先断开连接再压缩。');
      return;
    }
    await load({
      'confirm': true,
      'days': disable ? 0 : days,
      'once': once,
      'compact': compact
    });
  }

  Widget storageView() =>
      Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
        _Stats(items: [
          ('数据库', byteLabel(value('bytes'))),
          ('可复用空间', byteLabel(value('reusableBytes'))),
          ('明细', value('rows').toString()),
          ('已归档', value('archived').toString())
        ]),
        const SizedBox(height: 10),
        Text(value('days') == 0 ? '当前保留全部明细' : '自动整理已启用，保留 ${value("days")} 天'),
        if (data?['oldest'] != null)
          Text('最早明细  ${data!["oldest"].toString().replaceFirst("T", " ")} 时',
              style: Tokens.small),
        const Divider(height: 24),
        const Text('明细保留天数', style: Tokens.hint),
        Wrap(spacing: 6, children: [
          for (final n in <int>{7, 14, 30, 90, 180, 365, days})
            ChoiceChip(
                label: Text('$n 天'),
                selected: n == days,
                onSelected: busy ? null : (_) => setState(() => days = n))
        ]),
        const SizedBox(height: 8),
        Wrap(spacing: 8, runSpacing: 6, children: [
          OutlinedButton(
              onPressed: busy ? null : () => confirm(once: true),
              child: const Text('仅整理一次')),
          FilledButton(
              onPressed: busy ? null : () => confirm(),
              child: const Text('保存并自动整理')),
          if (value('days') > 0)
            TextButton(
                onPressed: busy ? null : () => confirm(disable: true),
                child: const Text('关闭自动整理')),
        ]),
        const Divider(height: 24),
        const Text(
            '归档保留小时流量，跨小时连接会按小时计数。释放的空间可直接复用，压缩可进一步缩小磁盘文件。Windows 的数据库还包含应用配置。',
            style: Tokens.small),
        TextButton.icon(
            onPressed: busy || widget.connected()
                ? null
                : () => confirm(compact: true),
            icon: const Icon(Icons.compress),
            label: Text(widget.connected() ? '断开后可压缩数据库' : '压缩数据库')),
      ]);
  Widget usageView() {
    final rows = NodeUsage.aggregate(data!['rows'] as List? ?? const []);
    int bytes = 0, estimate = 0, excluded = 0;
    for (final item in rows) {
      bytes += item.bytes;
      if (item.editable) {
        estimate += (item.bytes * widget.rate(item.name)).round();
      } else {
        excluded += item.bytes;
      }
    }
    return Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
      Text('${widget.date}  ·  按建连时实际前置汇总', style: Tokens.hint),
      const SizedBox(height: 10),
      _Stats(items: [
        ('全部流量', byteLabel(bytes)),
        ('折算用量', byteLabel(estimate)),
        ('未计费估算', byteLabel(excluded))
      ]),
      const SizedBox(height: 10),
      const Text('折算用量按当前倍率估计，不含直连与旧版无法识别前置的记录。实际扣量以服务商为准。',
          style: Tokens.small),
      ExpansionTile(
          tilePadding: EdgeInsets.zero,
          title: Text('剩余额度提醒 · ${threshold == 0 ? "关闭" : "$threshold%"}'),
          children: [
            const Text('依据订阅最近一次返回的总量和已用量。设为 0 可关闭提醒。', style: Tokens.small),
            Slider(
                value: threshold.toDouble(),
                min: 0,
                max: 100,
                divisions: 100,
                label: '$threshold%',
                onChanged: (v) => setState(() => threshold = v.round())),
            TextButton(
                onPressed: () async {
                  final saved = await widget.saveThreshold(threshold);
                  if (mounted && saved) setState(() => success = '已保存额度提醒');
                },
                child: const Text('保存提醒')),
          ]),
      if (rows.isEmpty) const Text('本时段暂无入库流量，切换历史时段后可以再次查看。'),
      for (final item in rows) ...[
        const Divider(),
        Text(item.editable ? widget.display(item.name) : item.name,
            style: Tokens.hint),
        if (item.exits.isNotEmpty)
          Text('出口  ${item.exits.map(widget.display).join("、")}',
              style: Tokens.small),
        Text('上传 ${byteLabel(item.up)}  ·  下载 ${byteLabel(item.down)}'),
        if (item.editable)
          Wrap(crossAxisAlignment: WrapCrossAlignment.center, children: [
            Text(
                '折算 ${byteLabel((item.bytes * widget.rate(item.name)).round())}',
                style: Tokens.small),
            TextButton(
                onPressed: () async {
                  final saved = await widget.edit(item.name);
                  if (saved && mounted) setState(() {});
                },
                child: Text('倍率 ×${widget.rate(item.name)} · 编辑')),
          ]),
      ]
    ]);
  }

  @override
  Widget build(BuildContext context) => PopScope(
      canPop: !busy,
      child: AlertDialog(
        scrollable: true,
        title: Text(widget.storage ? '历史存储与整理' : '前置流量与额度'),
        content: SizedBox(
            width: 520,
            child: Column(
                mainAxisSize: MainAxisSize.min,
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  if (busy) const LinearProgressIndicator(),
                  if (error != null)
                    Text(error!, style: const TextStyle(color: Tokens.bad)),
                  if (success != null)
                    Text(success!, style: const TextStyle(color: Tokens.ok)),
                  if (data != null)
                    (widget.storage ? storageView() : usageView()),
                ])),
        actions: [
          TextButton(
              onPressed: busy ? null : () => load(), child: const Text('刷新')),
          FilledButton(
              onPressed: busy ? null : () => Navigator.pop(context, changed),
              child: const Text('完成'))
        ],
      ));
}
