part of '../main.dart';

typedef _RouteCommand = Future<void> Function();

/// Search, group by region/line/source, measure all node latencies, and select routes.
extension _NodesPage on _HomePageState {
  Widget _nodesPage() {
    final scale = MediaQuery.textScalerOf(context).scale(14) / 14;
    final mobile = Tokens.contentWidth(context) / scale < 820;
    final visible = _nodes
        .where((node) => nodeMatchesQuery(node, _nodeQuery))
        .toList(growable: false);
    final groups = groupNodes(
      nodes: visible,
      regions: _regionByName,
      grouping: _nodeGrouping,
    );

    final activeRoute = _protectedNow && _connectionChange == null
        ? (_livePath.isEmpty ? [_activeNode] : _livePath)
        : const <String>[];
    // Search always reveals matches without changing manual disclosure.
    final collapsible = _nodeGrouping == NodeGrouping.source &&
        groups.length > 1 &&
        _nodeQuery.trim().isEmpty;
    final preferred = activeRoute.isNotEmpty
        ? activeRoute.toSet()
        : _chainEnabled
            ? _chainHops.toSet()
            : {if (_selectedNode != null) _selectedNode!};
    final expanded = <String>{};
    final items = <_NodeListItem>[];
    for (final group in groups) {
      items.add(_NodeListItem.group(group.label, group.nodes.length));
      final show = !collapsible ||
          (_sourceDisclosure[group.label] ??
              (preferred.isEmpty
                  ? group == groups.first
                  : group.nodes.any((node) => preferred.contains(node.name))));
      if (show) {
        expanded.add(group.label);
        for (final node in group.nodes) {
          items.add(_NodeListItem.entry(node));
        }
      }
    }

    final toolbar = _routeToolbar(visible.length, mobile: mobile);
    final results = groups.isEmpty
        ? SliverToBoxAdapter(
            child: Center(
                child: ConstrainedBox(
              constraints:
                  const BoxConstraints(maxWidth: Tokens.contentMaxWidth),
              child: _nodes.isEmpty
                  ? _EmptyState(
                      text: '尚未检索到可选节点。先前往「订阅」页面获取或合并节点。',
                      actionLabel: '前往获取节点',
                      onAction: () => _goTo(_AppPage.subscription),
                      secondaryActionLabel: '手动添加节点',
                      onSecondaryAction: () => unawaited(_showAddNodeDialog()),
                    )
                  : _EmptyState(
                      text: '没有名称匹配「$_nodeQuery」的节点。',
                      actionLabel: '清除搜索条件',
                      onAction: _clearNodeSearch,
                    ),
            )),
          )
        : SliverPadding(
            padding:
                EdgeInsets.symmetric(vertical: 6, horizontal: mobile ? 14 : 28),
            sliver: SliverList.builder(
              itemCount: items.length,
              itemBuilder: (context, index) {
                final item = items[index];
                return Center(
                  child: ConstrainedBox(
                    constraints:
                        const BoxConstraints(maxWidth: Tokens.contentMaxWidth),
                    child: switch (item) {
                      _GroupRow(:final label, :final count) => collapsible
                          ? Semantics(
                              expanded: expanded.contains(label),
                              button: true,
                              child: InkWell(
                                onTap: () => _refresh(() =>
                                    _sourceDisclosure[label] =
                                        !expanded.contains(label)),
                                child: Row(children: [
                                  const SizedBox(width: 10),
                                  Icon(expanded.contains(label)
                                      ? Icons.expand_more
                                      : Icons.chevron_right),
                                  Expanded(child: _groupRow(label, count)),
                                ]),
                              ),
                            )
                          : _groupRow(label, count),
                      _EntryRow(:final node) => KeyedSubtree(
                          key: ValueKey(node.name),
                          child: _nodeRow(node, activeRoute),
                        ),
                    },
                  ),
                );
              },
            ),
          );
    // On a short window the controls and list share one scrollable viewport.
    // This also accounts for the space taken by the on-screen keyboard.
    return LayoutBuilder(builder: (context, constraints) {
      final pin = constraints.maxHeight >= (mobile ? 300 : 400) * scale;
      return CustomScrollView(slivers: [
        if (pin)
          PinnedHeaderSliver(child: toolbar)
        else
          SliverToBoxAdapter(child: toolbar),
        results,
      ]);
    });
  }

  Widget _routeToolbar(int matches, {required bool mobile}) {
    final search = KeyedSubtree(
      key: const PageStorageKey('route-search'),
      child: _nodeSearchField(matches),
    );
    final tools = IconButton(
      tooltip: '线路工具',
      icon: const Icon(TerminalIcons.settings, size: 22),
      onPressed: _routeTools,
    );
    return Material(
      color: Tokens.background,
      child: Column(mainAxisSize: MainAxisSize.min, children: [
        Padding(
          padding: EdgeInsets.fromLTRB(mobile ? 14 : 28, mobile ? 10 : 16,
              mobile ? 14 : 28, mobile ? 8 : 14),
          child: _PageBody.constrained(Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              Row(spacing: 8, children: [
                Expanded(child: search),
                if (!mobile) ...[
                  _measureAllNodesButton(),
                  _reloadNodesButton(),
                  _addNodeButton(),
                ],
                tools,
              ]),
              const SizedBox(height: 10),
              if (mobile) ...[
                OutlinedButtonTheme(
                  data: OutlinedButtonThemeData(
                    style: OutlinedButtonTheme.of(context).style!.copyWith(
                          padding: const WidgetStatePropertyAll(
                              EdgeInsets.symmetric(horizontal: 4, vertical: 8)),
                          minimumSize:
                              const WidgetStatePropertyAll(Size(48, 48)),
                          visualDensity: VisualDensity.standard,
                        ),
                  ),
                  child: Row(spacing: 6, children: [
                    Expanded(
                        flex: 10,
                        child: _measureAllNodesButton(
                            label: '测全部延迟', compact: true)),
                    Expanded(flex: 11, child: _chainShortcut(compact: true)),
                    Expanded(flex: 13, child: _adaptiveButton(compact: true)),
                  ]),
                ),
                if (_chainLocked)
                  Padding(
                      padding: const EdgeInsets.only(top: 6),
                      child: _lockHint()),
              ] else ...[
                Wrap(
                    spacing: 8,
                    runSpacing: 6,
                    crossAxisAlignment: WrapCrossAlignment.center,
                    children: [
                      _groupingSegmentedButton(),
                      _chainShortcut(),
                      _adaptiveButton(),
                      if (!_chainEnabled)
                        for (final (value, title) in const [
                          ('auto', '自动选择'),
                          ('fallback', '故障转移')
                        ])
                          _ModeChip(
                            label: title,
                            selected: _routeMode == value,
                            onTap: _busy
                                ? null
                                : () => _saveAdaptive(
                                    {..._adaptive, 'mode': value}),
                          ),
                    ]),
                const SizedBox(height: 8),
                _lockHint(),
              ],
            ],
          )),
        ),
        const Divider(),
      ]),
    );
  }

  Future<void> _routeTools() async {
    final action = await showModalBottomSheet<_RouteCommand>(
        context: context,
        useSafeArea: true,
        isScrollControlled: true,
        builder: (sheet) => SingleChildScrollView(
            padding: const EdgeInsets.all(16),
            child: Column(
                mainAxisSize: MainAxisSize.min,
                crossAxisAlignment: CrossAxisAlignment.stretch,
                children: [
                  const _SectionHeader(
                      title: '线路工具',
                      subtitle: 'ROUTE TOOLS',
                      icon: TerminalIcons.settings),
                  _groupingSegmentedButtonForSheet(sheet),
                  const SizedBox(height: 8),
                  _lockHint(),
                  const Divider(height: 20),
                  for (final (label, command) in <(String, _RouteCommand?)>[
                    ('订阅分组与分流', _openPolicy),
                    ('代理链', _busy ? null : _editChain),
                    ('智能选路', _busy ? null : _showAdaptive),
                    (
                      '测全部节点',
                      _measuringNodes || _nodes.isEmpty
                          ? null
                          : _measureAllNodes
                    ),
                    if (_connected)
                      ('刷新', _busy ? null : _refreshNodes)
                    else
                      ('获取节点', _busy ? null : _fetchNodes),
                    ('添加节点', _busy ? null : _showAddNodeDialog),
                    ('生成 WARP 节点', _busy ? null : _showWarp),
                    ('CFNext 面板', _openCfPanels),
                    if (!_chainEnabled) ...[
                      (
                        '自动选择',
                        _busy
                            ? null
                            : () =>
                                _saveAdaptive({..._adaptive, 'mode': 'auto'})
                      ),
                      (
                        '故障转移',
                        _busy
                            ? null
                            : () => _saveAdaptive(
                                {..._adaptive, 'mode': 'fallback'})
                      ),
                    ],
                  ])
                    ListTile(
                        minTileHeight: 48,
                        title: Text(label, style: Tokens.body),
                        trailing: const Icon(Icons.chevron_right, size: 18),
                        enabled: command != null,
                        onTap: command == null
                            ? null
                            : () => Navigator.pop(sheet, command)),
                ])));
    if (!mounted) return;
    if (action == null) {
      _shellFocus.requestFocus();
    } else {
      await action();
    }
  }

  Widget _groupingSegmentedButtonForSheet(BuildContext sheet) =>
      Wrap(children: [
        for (final mode in NodeGrouping.values)
          Padding(
              padding: const EdgeInsets.symmetric(horizontal: 3),
              child: ChoiceChip(
                  label: Text(switch (mode) {
                    NodeGrouping.region => '按地区',
                    NodeGrouping.line => '按线路',
                    NodeGrouping.source => '按来源'
                  }),
                  selected: _nodeGrouping == mode,
                  onSelected: (_) {
                    _refresh(() => _nodeGrouping = mode);
                    Navigator.pop(sheet);
                  }))
      ]);

  Future<void> _openPolicy() async {
    try {
      final data = await _request('GET', '/api/subscription/policy');
      if (!mounted) return;
      await Navigator.of(context).push<void>(MaterialPageRoute(
          builder: (_) => SubscriptionPolicyPage(
              data: data,
              toggle: (enabled) async {
                await _request('PUT', '/api/settings',
                    body: {'importPolicy': enabled});
              })));
    } catch (e) {
      if (mounted) {
        ScaffoldMessenger.of(context)
            .showSnackBar(SnackBar(content: Text(e.toString())));
      }
    }
  }

  Widget _groupingSegmentedButton() => SegmentedButton<NodeGrouping>(
        segments: const [
          ButtonSegment(
            value: NodeGrouping.region,
            label: Text('按地区'),
            icon: Icon(Icons.public_rounded, size: 16),
          ),
          ButtonSegment(
            value: NodeGrouping.line,
            label: Text('按线路'),
            icon: Icon(Icons.route_rounded, size: 16),
          ),
          ButtonSegment(
            value: NodeGrouping.source,
            label: Text('按来源'),
            icon: Icon(Icons.hub_outlined, size: 16),
          ),
        ],
        selected: {_nodeGrouping},
        onSelectionChanged: (selection) =>
            _refresh(() => _nodeGrouping = selection.first),
      );

  Widget _groupRow(String label, int count) => Padding(
        padding: const EdgeInsets.fromLTRB(12, 15, 12, 15),
        child: Row(children: [
          Container(
            width: 3,
            height: 12,
            color: Tokens.yellow,
          ),
          const SizedBox(width: 6),
          Flexible(child: Text(label, style: Tokens.section)),
          const SizedBox(width: 8),
          Text('$count', style: Tokens.terminal.copyWith(fontSize: 14)),
          const SizedBox(width: 12),
          const SizedBox(width: 32,
              child: _AkStripes(height: 7, color: Tokens.hairlineBright)),
        ]),
      );

  Future<Map<String, dynamic>> _checkPlatforms(Map<String, dynamic> body) =>
      _request('POST', '/api/nodes/platforms', body: body);

  Future<void> _showCapabilities(String name) async {
    final query = _request('POST', '/api/nodes/capabilities', body: {'hops': [name]});
    await showDialog<void>(context: context, builder: (context) => AlertDialog(
      title: Text('节点能力 · $name'),
      content: SingleChildScrollView(child: FutureBuilder<Map<String, dynamic>>(
        future: query,
        builder: (context, result) {
          if (result.hasError) return SelectableText('检测失败：${result.error}');
          if (!result.hasData) return const Text('正在通过所选节点检测…');
          final lines = <String>[];
          for (final (key, label) in const [
            ('udp', 'UDP · 公网 NTP 回包'),
            ('quic', 'QUIC · UDP 443 握手（h3）'),
            ('ipv6', 'IPv6 出站 · IPv6 地址 TLS 握手'),
          ]) {
            final row = result.data![key] as Map<String, dynamic>;
            final detail = switch (row['status']) {
              'passed' => '通过 · ${row["ms"]} ms',
              'unsupported' => '不支持 · ${row["error"]}',
              'failed' => '本次未测通 · ${row["error"]}',
              _ => throw FormatException('未知检测状态：${row["status"]}'),
            };
            lines.add('$label\n$detail');
          }
          return SelectableText(lines.join('\n\n'));
        },
      )),
      actions: [TextButton(onPressed: () => Navigator.pop(context), child: const Text('关闭'))],
    ));
  }

  Future<void> _showNodeIp(String name) async {
    final query = _request('POST', '/api/nodes/ip', body: {
      'hops': [name]
    }).then((row) async {
      if (mounted && row['exitCountry'] is String) await _loadNodes();
      return row;
    });
    await showDialog<void>(
      context: context,
      builder: (context) => AlertDialog(
        title: Text('IP 检测 · $name'),
        content: SingleChildScrollView(
          child: FutureBuilder<Map<String, dynamic>>(
            future: query,
            builder: (context, result) {
              if (result.hasError) return SelectableText('查询失败：${result.error}');
              if (!result.hasData) return const Text('正在通过该节点查询出口…');
              final row = result.data!;
              final profile = row['profile'] as Map<String, dynamic>?;
              final traceIp = row['traceIp'] as String?;
              final lines = [
                '配置入口　${row["entry"]}',
                if (row['exitCountry'] case final String code)
                  '出口国家　${warpCountryLabel(code)}',
                if (row['exitCountryError'] case final String error)
                  '出口国家检测失败　$error',
                '',
                'IPPure',
                if (profile == null) '查询失败：${row["profileError"]}',
                if (profile != null) ...[
                  '出口 IP　${profile["ip"]}',
                  '位置　${[profile["country"], profile["region"], profile["city"]].whereType<String>().join(" · ")}',
                  'ASN　${profile["asn"] ?? "未提供"}',
                  '运营商　${profile["asOrganization"] ?? "未提供"}',
                  '住宅 IP　${switch (profile["isResidential"]) {true => "是", false => "否", _ => "未提供"}}',
                  '欺诈风险分　${profile["fraudScore"] ?? "未提供"}',
                ],
                '',
                'Cloudflare',
                if (traceIp != null) '出口 IP　$traceIp' else '查询失败：${row["traceError"]}',
                if (profile != null && traceIp != null)
                  profile['ip'] == traceIp ? '两个来源观测到相同出口' : '两个来源观测到不同出口',
              ];
              return SelectableText(lines.join('\n'));
            },
          ),
        ),
        actions: [TextButton(onPressed: () => Navigator.pop(context), child: const Text('关闭'))],
      ),
    );
  }

  Future<void> _shareNode(ProxyNode node) {
    Future<String> share(String format) async {
      final result = await _request('POST', '/api/nodes/share',
          body: {'name': node.name, 'format': format});
      return result['text'] as String;
    }
    Future<String>? link;
    Future<String> scanLink() => link ??= share('link');
    return showDialog<void>(
        context: context,
        builder: (_) => ShareDialog(
          title: '分享节点 · ${node.displayName}',
          formats: const {
            'original': '原始格式',
            'link': '协议分享链接',
            'base64': 'Base64 节点订阅',
            'clash': 'Clash YAML',
            'clash-json': 'Clash JSON',
            'sing-box': 'sing-box JSON',
          },
          initialFormat: 'original',
          payload: (format) => format == 'link' ? scanLink() : share(format),
          scanLink: scanLink,
        ),
      );
  }

  Widget _warpPool(BuildContext dialog, String name, String path, Map<String, dynamic> ranking) {
    final entries = (ranking['entries'] as List).cast<Map<String, dynamic>>();
    final unavailable = ranking['unavailable'] as Map<String, dynamic>? ?? const {};
    final selected = warpSelectedEndpoint(ranking);
    void act(String action, [String? endpoint]) => Navigator.pop(dialog, {
      'action': action, 'name': name, 'path': path, if (endpoint != null) 'endpoint': endpoint,
    });
    return Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
      Text(ranking['label'] as String, style: Theme.of(dialog).textTheme.titleMedium),
      if (entries.isEmpty) const Text('本批入口全部未测通。可复测本批地址，或重新优选获取新 IP。'),
      if (selected != null) SelectableText('已选入口　$selected'),
      for (final entry in entries) ListTile(
        contentPadding: EdgeInsets.zero,
        title: Text(entry['endpoint'] as String),
        subtitle: Text([
          '出口 IP　${entry['exitIp'] ?? '待复测'}　${entry['exitCountry'] == null ? '地区待测' : warpCountryLabel(entry['exitCountry'] as String)}',
          'TCP + UDP ${entry['successes']}/2　冷 ${entry['coldMs']} ms　热 ${entry['warmMs']} ms　UDP ${entry['udpMs']} ms',
          if (entry['downloadMbps'] != null) '下载 ${(entry['downloadMbps'] as num).toStringAsFixed(2)} Mbps'
          else if (entry['downloadError'] != null) '下载测速失败　${entry['downloadError']}'
          else '下载未测',
        ].join('\n')),
        trailing: entry['endpoint'] == selected ? const Icon(Icons.check)
            : TextButton(onPressed: () => act('choose', entry['endpoint'] as String), child: const Text('选用')),
      ),
      for (final item in unavailable.entries) ListTile(
        contentPadding: EdgeInsets.zero, title: Text('${item.key} · 未测通'), subtitle: Text(item.value as String)),
      TextButton(onPressed: (path == 'direct' ? !_connected : _connected) ? () => act('retest') : null,
          child: Text(path == 'direct' && _connected ? '断开后可复测本批 IP'
              : path != 'direct' && !_connected ? '连接原前置路径后可复测' : '复测本批 IP')),
    ]);
  }

  Future<void> _showWarp([ProxyNode? node]) async {
    final generating = node == null;
    var viaCurrent = !generating && _connected;
    var action = await showDialog<Map<String, dynamic>>(
      context: context,
      builder: (dialog) => StatefulBuilder(builder: (_, setDialogState) => AlertDialog(
        title: Text(generating ? '生成 Cloudflare WARP 节点' : 'WARP IP 优选 · ${node.name}'),
        content: SingleChildScrollView(child: Column(mainAxisSize: MainAxisSize.min, children: [
          if (generating) const SelectableText('SmartVPN 会向 Cloudflare 注册设备公钥。使用此服务须同意 Cloudflare 消费者服务条款。\n\nhttps://www.cloudflare.com/application/terms/'),
          const Text('优选会测试已有入口和本次抽取的新 IP，记录实测出口 IP 与地区，并对最多 4 个入口测下载速度。'),
          if (node != null && node.warpRankings.isNotEmpty)
            for (final group in node.warpRankings.entries)
              ExpansionTile(title: Text('已保存的入口 · ${group.value['label']}'), children: [
                _warpPool(dialog, node.name, group.key, group.value as Map<String, dynamic>),
              ]),
          CheckboxListTile(
            contentPadding: EdgeInsets.zero,
            title: const Text('通过当前节点优选 WARP 入口'),
            subtitle: Text(_connected ? '使用当前节点或代理链转发 UDP 探测' : '连接代理节点后可用'),
            value: viaCurrent,
            onChanged: _connected ? (value) => setDialogState(() => viaCurrent = value!) : null,
          ),
        ])),
        actions: [
          TextButton(onPressed: () => Navigator.pop(dialog), child: const Text('取消')),
          FilledButton(onPressed: !generating && _connected && !viaCurrent ? null : () => Navigator.pop(dialog, {
            'action': generating ? 'generate' : 'optimize', 'viaCurrent': viaCurrent,
            if (node != null) 'name': node.name else 'acceptTerms': true,
          }), child: Text(generating ? '同意并生成' : '重新优选')),
        ],
      )),
    );
    if (action == null) return;
    while (action != null) {
      if (!mounted) return;
      final choosing = action['action'] == 'choose';
      final operation = _request('POST', '/api/nodes/warp', body: action);
      action = await showDialog<Map<String, dynamic>>(
        context: context, barrierDismissible: false,
        builder: (dialog) => FutureBuilder<Map<String, dynamic>>(
          future: operation,
          builder: (_, snapshot) {
            final done = snapshot.connectionState == ConnectionState.done;
            final result = snapshot.data;
            return PopScope(canPop: done, child: AlertDialog(
              title: Text(!done ? (choosing ? '正在保存所选入口' : '正在测试 WARP 入口')
                  : snapshot.hasError ? 'WARP 操作失败' : '已保存 WARP 入口'),
              content: SingleChildScrollView(child: !done ? const LinearProgressIndicator()
                  : snapshot.hasError ? SelectableText(snapshot.error.toString())
                  : Column(mainAxisSize: MainAxisSize.min, children: [
                      if (_connected) const Text('选择保存在本机，重新连接使用此路径时生效。'),
                      _warpPool(dialog, result!['node']['name'] as String, result['path'] as String,
                          result['ranking'] as Map<String, dynamic>),
                    ])),
              actions: [if (done) TextButton(onPressed: () => Navigator.pop(dialog), child: const Text('关闭'))],
            ));
          },
        ),
      );
    }
    if (!mounted) return;
    try {
      await _loadNodes();
    } catch (e) {
      if (mounted) _refresh(() => _error = '读取最新节点列表失败：$e');
    }
  }

  Future<void> _openCfPanels() => showDialog<void>(
    context: context, barrierDismissible: false, builder: (_) => CfNextDialog(workspace: _cfPanels));

  Future<void> _openCdn(ProxyNode node) {
    final index = _chainEnabled ? _chainHops.indexOf(node.name) : -1;
    return showDialog<void>(context: context, barrierDismissible: false, builder: (_) => CdnDialog(
      name: node.name, prefix: index > 0 ? _chainHops.take(index).toList() : const [],
      sessions: _chainSessions?[_chainName] ?? const {}, panels: _cfPanels,
      post: (route, body) => _request('POST', route, body: body), onSaved: _loadNodes));
  }

  Widget _nodeRow(ProxyNode node, List<String> activeRoute) {
    final health = _nodeHealth[node.name];
    final region = _regionByName[node.name];
    final selected = !_chainEnabled && node.name == _selectedNode;
    final hop = activeRoute.indexOf(node.name);
    final active = hop >= 0;
    final country =
        (region != null && region.country.isNotEmpty) ? region.country : '—';
    final narrow = Tokens.contentWidth(context) < 880 ||
        MediaQuery.textScalerOf(context).scale(14) > 15.4;
    final protocol = nodeTransportProtocol(node);
    final network = node.network.toUpperCase();

    final measurements = _NodeActions(
      primary: [
        PathProbeButton(book: _probes, hops: [node.name], title: '测单节点'),
        PathSpeedButton(book: _speeds, hops: [node.name]),
        TextButton(
          onPressed: () => _compareNode(node.name),
          child: const Text('分段诊断'),
        ),
      ],
      details: () => [
        TextButton(
          onPressed: () => _editRate(node.name),
          child: Text('倍率 ×${_nodeRate(node.name)}'),
        ),
        if (node.network == 'ws' &&
            (node.tls || node.type == 'trojan') &&
            const {'vless', 'vmess', 'trojan'}.contains(node.type))
          TextButton(
              onPressed: _busy ? null : () => _openCdn(node),
              child: const Text('CDN 入口优选')),
        if (node.type.toLowerCase() == 'warp')
          TextButton(
            onPressed: _busy ? null : () => _showWarp(node),
            child: const Text('WARP IP 优选'),
          ),
        PlatformCheckButton(hops: [node.name], request: _checkPlatforms),
        TextButton(
            onPressed: () => _showCapabilities(node.name),
            child: const Text('能力检测')),
        TextButton(
            onPressed: () => _showNodeIp(node.name),
            child: const Text('IP 检测')),
        TextButton(
            onPressed: () => _shareNode(node), child: const Text('分享节点')),
      ],
    );

    final updated = health?.updatedAt;
    final hasPatrol = updated != null && updated.year > 1;
    final healthBadge = Column(
      mainAxisSize: MainAxisSize.min,
      crossAxisAlignment: CrossAxisAlignment.end,
      children: [
        _Badge(
          label: hasPatrol ? nodeHealthLabel(health?.state) : '待巡检',
          color: hasPatrol ? nodeHealthDot(health?.state) : Tokens.inkMuted,
          tint: Tokens.idleTint,
          showDot: hasPatrol,
        ),
        if (hasPatrol)
          Text(
              '巡检 ${formatHistoryTimestamp(updated.millisecondsSinceEpoch ~/ 1000).substring(5, 16)}',
              style: Tokens.hint),
      ],
    );

    final markBadge = active
        ? _Badge(
            label: activeRoute.length == 1
                ? '使用中'
                : (hop == activeRoute.length - 1 ? '出口' : '前置 ${hop + 1}'),
            color: Tokens.background,
            tint: Tokens.ok,
            showDot: true,
          )
        : (selected
            ? const _Badge(
                label: '已选',
                color: Tokens.background,
                tint: Tokens.yellow,
                showDot: true,
              )
            : const SizedBox.shrink());

    final meta = Wrap(
      spacing: 10,
      runSpacing: 4,
      crossAxisAlignment: WrapCrossAlignment.center,
      children: [
        if (narrow && (active || selected)) markBadge,
        if (narrow) healthBadge,
        if (country != '—')
          Text(country, style: Tokens.hint.copyWith(color: Tokens.inkMuted)),
        Text(node.type, style: Tokens.hint),
        _Badge(
          label: protocol,
          color: protocol == 'TCP' ? Tokens.cyan : Tokens.yellow,
          tint: protocol == 'TCP' ? Tokens.cyanTint : Tokens.yellowTint,
        ),
        if (network.isNotEmpty &&
            network != '—' &&
            !protocol.split('/').contains(network))
          Text(node.network, style: Tokens.hint),
        if (node.tls)
          const Text('TLS', style: TextStyle(fontSize: 11, color: Tokens.cyan)),
        if (node.manual)
          const _Badge(
            label: '手动节点',
            color: Tokens.yellow,
            tint: Tokens.yellowTint,
          ),
      ],
    );

    final select = Tooltip(
      message: _chainLocked ? '断开连接后才能停用代理链' : '选用 ${node.displayName}',
      child: TextButton(
        style: TextButton.styleFrom(
            foregroundColor: Tokens.cyanNeon,
            minimumSize: const Size(48, 48),
            padding: const EdgeInsets.symmetric(horizontal: 8)),
        onPressed: _busy || _chainLocked ? null : () => _chooseRoute(node),
        child: const Text('选用节点'),
      ),
    );
    final deleteButton = node.manual
        ? _AkHoverIconButton(
            padding: const EdgeInsets.all(8),
            size: 16,
            tooltip: '删除此手动节点',
            color: Tokens.errorInk,
            onPressed: _busy || _kernelRunning
                ? null
                : () => unawaited(_deleteManualNode(node.name)),
            icon: const Icon(Icons.delete_outline_rounded, size: 16),
          )
        : null;

    return _AkHoverRow(
      selected: selected || active,
      accentColor:
          active ? Tokens.ok : (selected ? Tokens.yellow : Tokens.cyan),
      padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 10),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.center,
        children: [
          Expanded(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              mainAxisSize: MainAxisSize.min,
              children: [
                Row(children: [
                  Expanded(
                    child: Tooltip(
                      message: node.displayName,
                      child: Text(
                        node.displayName,
                        maxLines: 1,
                        overflow: TextOverflow.ellipsis,
                        style: TextStyle(
                          fontSize: 15,
                          fontWeight: active || selected
                              ? FontWeight.w700
                              : FontWeight.w500,
                          color: Tokens.ink,
                        ),
                      ),
                    ),
                  ),
                  if (narrow && !(selected && _routeMode == 'manual')) select,
                ]),
                const SizedBox(height: 3),
                meta,
                if (narrow) ...[
                  const SizedBox(height: 4),
                  Row(children: [
                    Expanded(child: measurements),
                    if (deleteButton != null) deleteButton,
                  ]),
                ],
              ],
            ),
          ),
          if (!narrow) ...[
            const SizedBox(width: 12),
            if (deleteButton != null) deleteButton,
            Expanded(flex: 2, child: measurements),
            const SizedBox(width: 10),
            SizedBox(
              width: 120,
              child:
                  Align(alignment: Alignment.centerRight, child: healthBadge),
            ),
            const SizedBox(width: 6),
            SizedBox(
                width: 72,
                child:
                    Align(alignment: Alignment.centerRight, child: markBadge)),
            SizedBox(
                width: 84,
                child: selected && _routeMode == 'manual' ? null : select),
          ],
        ],
      ),
    );
  }

  bool get _chainLocked => _chainEnabled && _switchLocked;

  Future<void> _chooseRoute(ProxyNode node) async {
    if (_chainEnabled) {
      final confirmed = await showDialog<bool>(
        context: context,
        builder: (dialog) => AlertDialog(
          title: const Text('改用单节点？'),
          content: Text('选用「${node.displayName}」将停用当前代理链。已保存的链路和各跳设置会保留。'),
          actions: [
            TextButton(
                onPressed: () => Navigator.pop(dialog, false),
                child: const Text('保留代理链')),
            FilledButton(
                onPressed: () => Navigator.pop(dialog, true),
                child: const Text('改用单节点')),
          ],
        ),
      );
      if (!mounted || confirmed != true) return;
    }
    await _selectNode(node.name);
  }

  void _clearNodeSearch() {
    _nodeSearch.clear();
    _refresh(() => _nodeQuery = '');
    _nodeFocus.requestFocus();
  }

  Widget _nodeSearchField(int matches) => TextField(
        key: _nodeSearchKey,
        focusNode: _nodeFocus,
        controller: _nodeSearch,
        textInputAction: TextInputAction.search,
        onChanged: (value) => _refresh(() => _nodeQuery = value),
        decoration: InputDecoration(
          hintText: '搜索节点名称',
          prefixIcon: const Icon(TerminalIcons.search, size: 18),
          suffixText:
              _nodeQuery.trim().isEmpty ? null : '$matches / ${_nodes.length}',
          suffixStyle: Tokens.hint.copyWith(color: Tokens.cyan),
          suffixIcon: _nodeQuery.isNotEmpty
              ? IconButton(
                  tooltip: '清除搜索',
                  icon: const Icon(Icons.clear_rounded, size: 16),
                  onPressed: _clearNodeSearch,
                )
              : null,
        ),
      );

  Widget _chainShortcut({bool compact = false}) => OutlinedButton.icon(
        onPressed: _busy ? null : _editChain,
        style: _chainEnabled
            ? OutlinedButton.styleFrom(
                foregroundColor: Tokens.yellow,
                iconColor: Tokens.yellow,
                backgroundColor: const Color(0xFF35332B),
                side: BorderSide.none,
              )
            : null,
        icon: compact ? null : const Icon(TerminalIcons.chain, size: 18),
        label: Text(_chainEnabled ? '代理链 (${_chainHops.length}跳)' : '代理链'),
      );

  Widget _measureAllNodesButton(
          {String label = '测全部节点', bool compact = false}) =>
      OutlinedButton.icon(
        onPressed: _measuringNodes || _nodes.isEmpty ? null : _measureAllNodes,
        icon: compact ? null : const Icon(TerminalIcons.latency, size: 18),
        label: Text(_measuringNodes ? '已测 $_probeDone/$_probeTotal' : label),
      );

  Widget _reloadNodesButton() => OutlinedButton.icon(
        onPressed: _busy ? null : (_connected ? _refreshNodes : _fetchNodes),
        icon: const Icon(Icons.refresh_rounded, size: 16),
        label: Text(_connected ? '刷新' : '获取节点'),
      );

  Widget _addNodeButton() => OutlinedButton.icon(
        onPressed: _busy ? null : () => unawaited(_showAddNodeDialog()),
        icon: const Icon(Icons.add_rounded, size: 16),
        label: const Text('添加节点'),
      );

  Widget _lockHint() => Text(
        _chainLocked
            ? '已启用代理链。断开连接后可改用单节点。'
            : _lockedRegion.isEmpty
                ? '选用节点后将自动锁定到其实测出口地区。'
                : '已锁定 $_lockedRegion，故障时在同地区候选内转移，不会跨地区直连。',
        style: Tokens.hint,
      );
}

/// Expanding tools only rebuilds this row. Name keys keep expanded state
/// from being attached to another node after filtering the list.
class _NodeActions extends StatefulWidget {
  const _NodeActions({required this.primary, required this.details});

  final List<Widget> primary;
  final List<Widget> Function() details;

  @override
  State<_NodeActions> createState() => _NodeActionsState();
}

class _NodeActionsState extends State<_NodeActions> {
  bool expanded = false;

  @override
  Widget build(BuildContext context) {
    final reduced = MediaQuery.disableAnimationsOf(context);
    const duration = Duration(milliseconds: 180);
    final details = expanded
        ? Column(crossAxisAlignment: CrossAxisAlignment.stretch, children: [
            const Divider(height: 8),
            Wrap(children: widget.details()),
          ])
        : const SizedBox.shrink();
    return TextButtonTheme(
      data: TextButtonThemeData(
        style: TextButton.styleFrom(
          foregroundColor: Tokens.cyanNeon,
          padding: const EdgeInsets.symmetric(horizontal: 7),
          minimumSize: const Size(48, 48),
        ),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        mainAxisSize: MainAxisSize.min,
        children: [
          Row(children: [
            Expanded(
              child: Wrap(
                crossAxisAlignment: WrapCrossAlignment.center,
                children: widget.primary,
              ),
            ),
            Semantics(
              expanded: expanded,
              child: IconButton(
                tooltip: expanded ? '收起节点工具' : '更多节点工具',
                onPressed: () => setState(() => expanded = !expanded),
                icon: AnimatedRotation(
                  turns: expanded ? 0.5 : 0,
                  duration: reduced ? Duration.zero : duration,
                  curve: Curves.easeOutCubic,
                  child: const Icon(Icons.keyboard_arrow_down_rounded),
                ),
              ),
            ),
          ]),
          if (reduced)
            details
          else
            AnimatedSize(
              alignment: Alignment.topLeft,
              duration: duration,
              curve: Curves.easeOutCubic,
              child: details,
            ),
        ],
      ),
    );
  }
}

sealed class _NodeListItem {
  const _NodeListItem();

  const factory _NodeListItem.group(String label, int count) = _GroupRow;
  const factory _NodeListItem.entry(ProxyNode node) = _EntryRow;
}

class _GroupRow extends _NodeListItem {
  const _GroupRow(this.label, this.count);
  final String label;
  final int count;
}

class _EntryRow extends _NodeListItem {
  const _EntryRow(this.node);
  final ProxyNode node;
}
