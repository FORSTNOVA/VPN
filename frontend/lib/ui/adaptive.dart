part of '../main.dart';

const _routeModes = {
  'manual': '手动',
  'auto': '自动选择',
  'fallback': '故障转移',
  'fixed': '固定出口',
};
const _strategies = {
  'stability': '稳定优先',
  'latency': '低延迟优先',
  'speed': '速度优先',
  'economy':'经济优先',
};
const _energyModes = {
  'saver': '省电',
  'balanced': '均衡',
  'performance': '高性能',
};

extension _AdaptiveRouting on _HomePageState {
  String get _routeModeLabel => switch (_routeModes[_routeMode]) {
        final label? => label,
        null => '未识别（$_routeMode）',
      };

  Widget _adaptiveButton({bool compact = false}) => OutlinedButton.icon(
        onPressed: _busy ? null : _showAdaptive,
        icon: compact ? null : const Icon(Icons.alt_route, size: 16),
        label: Text('智能选路 · $_routeModeLabel'),
      );

  Future<void> _saveAdaptive(Map<String, dynamic> next) async {
    if (_busy) return;
    _refresh(() {
      _busy = true;
      _error = null;
    });
    try {
      await _request('PUT', '/api/adaptive', body: next);
      await _loadState();
      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(SnackBar(
          content: Text(_connected ? '选路策略已应用，新连接使用新策略' : '选路策略已保存，连接时生效'),
        ));
      }
    } catch (e) {
      if (mounted) {
        _refresh(() => _error = e.toString().replaceFirst('Exception: ', ''));
      }
    } finally {
      if (mounted) _refresh(() => _busy = false);
    }
  }

  Future<void> _showAdaptive() async {
    var mode = _routeMode;
    var strategy = _adaptive['strategy'] as String? ?? 'stability';
    var energy = _energy;
    var hedge =
        (_adaptive['hedgeMs'] as num? ?? 500).toDouble().clamp(100.0, 2000.0);
    final result = await showDialog<Map<String, dynamic>>(
      context: context,
      builder: (context) => StatefulBuilder(builder: (context, update) {
        Widget options(String title, Map<String, String> choices,
                String current, ValueChanged<String> select) =>
            Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
              Text(title, style: Tokens.hint),
              const SizedBox(height: 4),
              Wrap(spacing: 6, runSpacing: 4, children: [
                for (final item in choices.entries)
                  ChoiceChip(
                      label: Text(item.value),
                      selected: current == item.key,
                      onSelected: (_) => update(() => select(item.key))),
              ]),
            ]);
        return AlertDialog(
          title: const Text('智能选路'),
          scrollable: true,
          content: SizedBox(
              width: 500,
              child: Column(
                mainAxisSize: MainAxisSize.min,
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  options('切换方式', _routeModes, mode, (v) => mode = v),
                  const SizedBox(height: 8),
                  Text(
                      switch (mode) {
                        'fixed' => _chainEnabled
                            ? '保留最后一跳，比较整链的延迟和稳定性。首选前置核验失败时，同轮最多核对 3 条备用路径，出口 IP 一致才切换。'
                            : '锁定已选节点。启用代理链并为前置跳添加候选后，可以自动优化前置路径。',
                        'fallback' => '当前路径连续失败后，按配置顺序尝试可用候选。恢复后遵守冷却期。',
                        'auto' => '按实测延迟、成功率、抖动和历史表现选路。代理链只使用已配置的候选组合。',
                        _ => '开启定时通路检测后，连续异常时仅尝试同一出口或已验证的同地区出口。',
                      },
                      style: Tokens.small),
                  if (_lockedRegion.isNotEmpty)
                    Text('地区锁 · $_lockedRegion，仅使用验证有效的出口', style: Tokens.hint),
                  const SizedBox(height: 16),
                  options('评分偏好', _strategies, strategy, (v) => strategy = v),
                  if (strategy == 'stability' &&
                      (mode == 'fixed' || mode == 'auto'))
                    const Text(
                        '优先选择稳定且延迟低的路径。正常切换前需连续测通，综合耗时至少降低 10% 且节省 30 ms。故障时优先恢复连接。',
                        style: Tokens.small),
                  if (strategy=='economy')
                    const Text('遵守稳定性和驻留限制。整链表现接近且近期失败率不更高时，优先选低倍率前置。',style:Tokens.small),
                  if (strategy == 'speed')
                    Text(
                        energy == 'saver'
                            ? '省电模式不主动下载测速。'
                            : '每次启动选路后，每 30 分钟最多采样 4 次，每次下载 128 KiB。',
                        style: Tokens.small),
                  const SizedBox(height: 16),
                  options('运行模式', _energyModes, energy, (v) => energy = v),
                  Text(
                      switch (energy) {
                        'saver' => '减少候选探测，前台流量每 5 秒更新。',
                        'performance' => '提高巡检频率，前台流量每秒更新。',
                        _ => '线路稳定后降低巡检频率，前台流量每 2 秒更新。',
                      },
                      style: Tokens.small),
                  const SizedBox(height: 16),
                  Text('境外 DoH 备用请求延迟 · ${hedge.round()} ms',
                      style: Tokens.hint),
                  Slider(
                      value: hedge,
                      min: 100,
                      max: 2000,
                      divisions: 38,
                      label: '${hedge.round()} ms',
                      onChanged: (v) => update(() => hedge = v)),
                  const Text(
                      '开启国内加速和 DNS 保护时，境外分类查询经代理访问 Cloudflare 或 Google。主请求失败会立即尝试备用上游。',
                      style: Tokens.small),
                ],
              )),
          actions: [
            TextButton(
                onPressed: () => Navigator.pop(context),
                child: const Text('取消')),
            FilledButton(
                onPressed: () => Navigator.pop(context, <String, dynamic>{
                      'mode': mode,
                      'strategy': strategy,
                      'energy': energy,
                      'hedgeMs': hedge.round(),
                    }),
                child: const Text('应用策略')),
          ],
        );
      }),
    );
    if (mounted && result != null) await _saveAdaptive(result);
  }

  Widget _candidatePanel(List<Map> paths) {
    return ExpansionTile(
      key: const PageStorageKey('candidates'),
      tilePadding: EdgeInsets.zero,
      childrenPadding: const EdgeInsets.only(bottom: 8),
      expandedCrossAxisAlignment: CrossAxisAlignment.start,
      title: Text('本轮候选 · ${paths.length} 条', style: Tokens.hint),
      children: [
        const Text(
          '综合耗时包含整链延迟、抖动和失败代价，越低越好。成功次数统计最近 16 次巡检，评分也参考当前时段的历史记录。',
          style: Tokens.small,
        ),
        for (final path in paths) ...[
          const Divider(),
          Text(_displayPath(path['path'].toString()), style: Tokens.hint),
          Text(
            '${path["reason"]}  ·  成功 ${path["successes"]}/${path["samples"]}',
            style: Tokens.small,
          ),
          if (path['rate'] is num)
            Text('前置 ×${path["rate"]}  ·  业务建连 ${path["dialSuccesses"]}/${path["dialSamples"]}',style:Tokens.small),
          if (path['costMs'] is num)
            Text(
              '综合 ${path["costMs"]} ms  ·  延迟 ${path["latencyMs"]} ms  ·  抖动 ${path["jitterMs"]} ms',
              style: Tokens.small,
            ),
        ],
      ],
    );
  }

  Widget _routingPanel() {
    final last = _routing['last'] as Map? ?? const {};
    final paths =
        (last['candidates'] as List? ?? const []).whereType<Map>().toList();
    final events = _routing['events'] as List? ?? const [];
    final dns = _dnsStats;
    final transports = transportDiagnostics(_routing, dns);
    final queries = (dns['queries'] as num? ?? 0).toInt();
    final hits = (dns['hits'] as num? ?? 0).toInt();
    final failures = (dns['failures'] as num? ?? 0).toInt();
    final refresh = (dns['refreshes'] as num? ?? 0).toInt();
    final total = hits + queries - refresh;
    final costs = dns['upstreamMs'] as List? ?? const [];
    String estimate(dynamic ms) => ms is num && ms > 0 ? '$ms ms' : '待测';
    String rate(int n, int all) =>
        all <= 0 ? '—' : '${(100 * n / all).clamp(0, 100).toStringAsFixed(1)}%';
    return _Panel(
        child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
      Wrap(
          spacing: 12,
          runSpacing: 6,
          crossAxisAlignment: WrapCrossAlignment.center,
          children: [
            _adaptiveButton(),
            Text(
                '${_strategies[_adaptive["strategy"]] ?? "稳定优先"} · ${_energyModes[_energy]}',
                style: Tokens.hint),
          ]),
      const SizedBox(height: 10),
      if (_connected)
        Text('当前路径  ${_displayPath(_activeNode)}')
      else
        const Text('连接后显示本次选路和 DNS 统计。'),
      if (_routeMode=='fixed') ...[
        const Divider(),_exitDetails(settings:true),
      ],
      if (last['fallbackTarget']==true) const Text('首选站异常，本轮按备用站结果比较。',style:Tokens.hint),
      if (last['unpaired'] is num && last['unpaired']>0) Text('有 ${last["unpaired"]} 条路径没有同站结果，本轮不参与排名。',style:Tokens.small),
      if (last.isNotEmpty) ...[
        Text(
            '本轮检测 ${last["checked"]}/${last["total"]}  ·  评分 ${last["score"]}  ·  下轮约 ${last["nextSec"]} 秒后',
            style: Tokens.small),
        Text(
            '延迟 ${last["latencyMs"]} ms  ·  抖动 ${last["jitterMs"]} ms  ·  连续失败 ${last["failures"]} 次',
            style: Tokens.small),
        if (last['verificationAttempts'] is num &&
            last['verificationAttempts'] > 0)
          Text('本轮核验了 ${last["verificationAttempts"]} 条备用路径',
              style: Tokens.small),
        if (last['speedKiBs'] is num)
          Text('下载采样 ${(last["speedKiBs"] as num).round()} KiB/s'),
        if (last['failedHop'] != null) Text('最近异常可能位于第 ${last["failedHop"]} 跳'),
        if (last['note']?.toString().isNotEmpty == true)
          Text(last['note'].toString()),
        if (last['exitVerified'] == true)
          const Text('已记录本次连接的出口 IP，用于切换前核对。', style: Tokens.small),
      ],
      if (paths.length > 1) _candidatePanel(paths),
      if (dns['enabled'] == true) ...[
        const Divider(),
        Text(
            '分流 DoH  ·  平均 ${estimate(dns["latencyMs"])}  ·  缓存命中 ${rate(hits, total)}  ·  失败 ${rate(failures, queries)}'),
        if (dns['directQueries'] case final int count when count > 0)
          Text(
              '直连 DoH  ·  平均 ${estimate(dns["directLatencyMs"])}  ·  查询 $count 次  ·  失败 ${dns["directFailures"]} 次',
              style: Tokens.small),
        if (costs.length == 2)
          Text(
              '上游耗时估计  Cloudflare ${estimate(costs[0])}  ·  Google ${estimate(costs[1])}',
              style: Tokens.small),
        Text('上游查询 $queries 次  ·  备用请求 ${dns["hedges"]} 次  ·  提前刷新 $refresh 次',
            style: Tokens.small),
      ],
      if (transports.isNotEmpty) ...[
        const Divider(),
        const Text('TCP、UDP 与 QUIC', style: Tokens.hint),
        for (final line in transports)
          Padding(
              padding: const EdgeInsets.only(top: 4),
              child: Text(line, style: Tokens.small)),
      ],
      if (events.isNotEmpty) ...[
        const Divider(),
        const Text('近期切换', style: Tokens.hint),
        for (final event in events.whereType<Map>().take(5)) ...[
          Text(
              '${const {"score":"评分更优","economy":"降低倍率","exitDrift":"出口变化"}[event["trigger"]] ?? "连续异常"}  ·  ${_displayPath(event["fromNode"])}  →  ${_displayPath(event["toNode"])}',
              style: Tokens.small),
          if (event['fromCostMs'] is num && event['toCostMs'] is num)
            Text('综合耗时 ${event["fromCostMs"]} → ${event["toCostMs"]} ms',
                style: Tokens.small),
        ],
      ],
    ]));
  }
}
