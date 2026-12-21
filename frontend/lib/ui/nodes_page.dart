part of '../main.dart';

/// Search, group by region/line/source, measure all node latencies, and select routes.
extension _NodesPage on _HomePageState {
  Widget _nodesPage() {
    final size = MediaQuery.sizeOf(context);
    final scale = MediaQuery.textScalerOf(context).scale(14) / 14;
    final narrow = size.width < 1100 || scale > 1.1;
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
    final items = <_NodeListItem>[];
    for (final group in groups) {
      items.add(_NodeListItem.group(group.label, group.nodes.length));
      if (_nodeGrouping == NodeGrouping.source &&
          groups.length > 1 &&
          _nodeQuery.trim().isEmpty &&
          !_expandedSources.contains(group.label)) {
        continue;
      }
      for (final node in group.nodes) {
        items.add(_NodeListItem.entry(node));
      }
    }

    final mobile = size.width < Tokens.mobileBreakpoint ||
        (_androidOverview && size.shortestSide < Tokens.mobileBreakpoint);
    final toolbar = Material(
      color: Tokens.background,
      child: Column(mainAxisSize: MainAxisSize.min, children: [
        if (mobile) ...[
          Padding(
              padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 4),
              child: Row(children: [
                Expanded(child: _nodeSearchField(visible.length)),
                IconButton(
                    tooltip: "线路工具",
                    icon: const Icon(TerminalIcons.settings),
                    onPressed: _mobileRouteTools)
              ])),
          SingleChildScrollView(
            scrollDirection: Axis.horizontal,
            padding: const EdgeInsets.symmetric(horizontal: 12),
            child: OutlinedButtonTheme(
              data: OutlinedButtonThemeData(
                style: OutlinedButtonTheme.of(context).style!.copyWith(
                      padding: const WidgetStatePropertyAll(
                          EdgeInsets.symmetric(horizontal: 10, vertical: 4)),
                      minimumSize: const WidgetStatePropertyAll(Size(0, 34)),
                    ),
              ),
              child: Row(spacing: 6, children: [
                _measureAllNodesButton(label: '测全部延迟'),
                _chainShortcut(),
                _adaptiveButton(),
                OutlinedButton.icon(
                  onPressed: _openPolicy,
                  icon: const Icon(Icons.rule_folder_outlined, size: 16),
                  label: const Text('订阅分流'),
                ),
                OutlinedButton.icon(
                  onPressed: _openCfPanels,
                  icon: const Icon(Icons.cloud_sync_outlined, size: 16),
                  label: const Text('CFNext 面板'),
                ),
                OutlinedButton.icon(
                  onPressed: _busy ? null : () => _showWarp(),
                  icon: const Icon(Icons.cloud_outlined, size: 16),
                  label: const Text('生成 WARP'),
                ),
              ]),
            ),
          ),
        ] else
          Padding(
            padding: EdgeInsets.fromLTRB(
              narrow ? 14 : 28,
              narrow ? 12 : 20,
              narrow ? 14 : 28,
              14,
            ),
            child: Center(
              child: ConstrainedBox(
                constraints:
                    const BoxConstraints(maxWidth: Tokens.contentMaxWidth),
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    // Top Search and Grouping Controls
                    if (narrow) ...[
                      _nodeSearchField(visible.length),
                      const SizedBox(height: 10),
                      Row(children: [
                        Expanded(child: _groupingSegmentedButton()),
                      ]),
                      const SizedBox(height: 10),
                      Wrap(
                        spacing: 8,
                        runSpacing: 8,
                        children: [
                          _measureAllNodesButton(),
                          _reloadNodesButton(),
                          _addNodeButton(),
                        ],
                      ),
                    ] else
                      Row(children: [
                        _groupingSegmentedButton(),
                        const SizedBox(width: 14),
                        Expanded(child: _nodeSearchField(visible.length)),
                        const SizedBox(width: 10),
                        _measureAllNodesButton(),
                        const SizedBox(width: 8),
                        _reloadNodesButton(),
                        const SizedBox(width: 8),
                        _addNodeButton(),
                      ]),
                    const SizedBox(height: 14),

                    // Mode Selection and Lock Hint
                    Wrap(
                      spacing: 10,
                      runSpacing: 8,
                      crossAxisAlignment: WrapCrossAlignment.center,
                      children: [
                        if (!mobile)
                          OutlinedButton.icon(
                            onPressed: _busy ? null : () => _showWarp(),
                            icon: const Icon(Icons.cloud_outlined, size: 16),
                            label: const Text('生成 WARP 节点'),
                          ),
                        OutlinedButton(
                            onPressed: _openCfPanels,
                            child: const Text('CFNext 面板')),
                        const Text('选择模式', style: Tokens.hint),
                        _adaptiveButton(),
                        if (!_chainEnabled) ...[
                          _ModeChip(
                            label: '自动选择',
                            selected: _routeMode == 'auto',
                            onTap: () => unawaited(
                                _saveAdaptive({..._adaptive, 'mode': 'auto'})),
                          ),
                          _ModeChip(
                            label: '故障转移',
                            selected: _routeMode == 'fallback',
                            onTap: () => unawaited(_saveAdaptive(
                                {..._adaptive, 'mode': 'fallback'})),
                          ),
                          const SizedBox(width: 4),
                        ],
                        OutlinedButton.icon(
                          onPressed:
                              _busy ? null : () => unawaited(_editChain()),
                          icon: const Icon(Icons.link, size: 16),
                          label: const Text('代理链'),
                        ),
                        if (_chainEnabled)
                          Text(_chainName.isEmpty
                              ? _displayPath(_chainHops.join(' → '))
                              : _chainName),
                        TextButton(
                            onPressed: _openPolicy,
                            child: const Text('订阅分组与分流')),
                        _lockHint(),
                      ],
                    ),
                  ],
                ),
              ),
            ),
          ),
        const Divider(height: 1),
      ]),
    );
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
                      onAction: () => _refresh(() {
                        _nodeSearch.clear();
                        _nodeQuery = '';
                      }),
                    ),
            )),
          )
        : SliverPadding(
            padding: const EdgeInsets.symmetric(vertical: 6),
            sliver: SliverList.builder(
              itemCount: items.length,
              itemBuilder: (context, index) {
                final item = items[index];
                return Center(
                  child: ConstrainedBox(
                    constraints:
                        const BoxConstraints(maxWidth: Tokens.contentMaxWidth),
                    child: switch (item) {
                      _GroupRow(:final label, :final count) =>
                        _nodeGrouping == NodeGrouping.source &&
                                groups.length > 1 &&
                                _nodeQuery.trim().isEmpty
                            ? InkWell(
                                onTap: () => _refresh(() {
                                      if (!_expandedSources.remove(label)) {
                                        _expandedSources.add(label);
                                      }
                                    }),
                                child: Row(children: [
                                  Icon(_expandedSources.contains(label)
                                      ? Icons.expand_more
                                      : Icons.chevron_right),
                                  Expanded(child: _groupRow(label, count))
                                ]))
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
      final pin = constraints.maxHeight >= (mobile ? 300 : 510) * scale;
      return CustomScrollView(slivers: [
        if (pin)
          PinnedHeaderSliver(child: toolbar)
        else
          SliverToBoxAdapter(child: toolbar),
        results,
      ]);
    });
  }

  Future<void> _mobileRouteTools() async {
    final action = await showModalBottomSheet<String>(
        context: context,
        useSafeArea: true,
        isScrollControlled: true,
        builder: (sheet) => SingleChildScrollView(
            padding: const EdgeInsets.all(16),
            child: Column(mainAxisSize: MainAxisSize.min, children: [
              _groupingSegmentedButtonForSheet(sheet),
              for (final item in <(String, bool)>[
                ('订阅分组与分流', true),
                ('代理链', !_busy),
                ('智能选路', !_busy),
                ('测全部节点', !_measuringNodes && _nodes.isNotEmpty),
                (_connected ? '刷新' : '获取节点', !_busy),
                ('添加节点', !_busy),
                ('生成 WARP 节点', !_busy),
                ('CFNext 面板', true),
                if (!_chainEnabled) ...[('自动选择', !_busy), ('故障转移', !_busy)]
              ])
                ListTile(
                    dense: true,
                    title: Text(item.$1),
                    enabled: item.$2,
                    onTap: () => Navigator.pop(sheet, item.$1)),
            ])));
    if (!mounted || action == null) return;
    switch (action) {
      case 'CFNext 面板':
        await _openCfPanels();
        break;
      case '订阅分组与分流':
        await _openPolicy();
        break;
      case '智能选路':
        await _showAdaptive();
        break;
      case '代理链':
        await _editChain();
        break;
      case '测全部节点':
        await _measureAllNodes();
        break;
      case '刷新':
        await _refreshNodes();
        break;
      case '获取节点':
        await _fetchNodes();
        break;
      case '生成 WARP 节点':
        await _showWarp();
        break;
      case '添加节点':
        await _showAddNodeDialog();
        break;
      case '自动选择':
        await _saveAdaptive({..._adaptive, 'mode': 'auto'});
        break;
      case '故障转移':
        await _saveAdaptive({..._adaptive, 'mode': 'fallback'});
        break;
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
        padding: const EdgeInsets.fromLTRB(16, 16, 16, 6),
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
    final selected = node.name == _selectedNode;
    final hop = activeRoute.indexOf(node.name);
    final active = hop >= 0;
    final country =
        (region != null && region.country.isNotEmpty) ? region.country : '—';
    final narrow = MediaQuery.sizeOf(context).width < 1100 ||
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

    final deleteButton = node.manual
        ? _AkHoverIconButton(
            padding: const EdgeInsets.all(8),
            size: 16,
            tooltip: '删除此手动节点',
            color: Tokens.bad,
            onPressed: _busy || _kernelRunning
                ? null
                : () => unawaited(_deleteManualNode(node.name)),
            icon: const Icon(Icons.delete_outline_rounded, size: 16),
          )
        : null;

    return _AkHoverRow(
      onTap: _busy || (_chainEnabled && _kernelRunning && !Platform.isWindows)
          ? null
          : () => unawaited(_selectNode(node.name)),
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
                  if (narrow && (active || selected)) ...[
                    const SizedBox(width: 8),
                    markBadge,
                  ],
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
              width: 78,
              child: Align(alignment: Alignment.centerRight, child: markBadge),
            ),
          ],
        ],
      ),
    );
  }

  Widget _nodeSearchField(int matches) => TextField(
        key: _nodeSearchKey,
        controller: _nodeSearch,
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
                  onPressed: () => _refresh(() {
                    _nodeSearch.clear();
                    _nodeQuery = '';
                  }),
                )
              : null,
        ),
      );

  Widget _chainShortcut() => OutlinedButton.icon(
        onPressed: _busy ? null : _editChain,
        style: _chainEnabled
            ? OutlinedButton.styleFrom(
                foregroundColor: Tokens.yellow,
                iconColor: Tokens.yellow,
                backgroundColor: const Color(0xFF35332B),
                side: BorderSide.none,
              )
            : null,
        icon: const Icon(TerminalIcons.chain, size: 18),
        label: Text(_chainEnabled ? '代理链 (${_chainHops.length}跳)' : '代理链'),
      );

  Widget _measureAllNodesButton({String label = '测全部节点'}) =>
      OutlinedButton.icon(
        onPressed: _measuringNodes || _nodes.isEmpty ? null : _measureAllNodes,
        icon: const Icon(TerminalIcons.latency, size: 18),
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
        _lockedRegion.isEmpty
            ? '选用节点后将自动锁定到其实测出口地区。'
            : '已锁定 $_lockedRegion，故障时在同地区候选内转移，不会跨地区直连。',
        style: Tokens.hint,
        overflow: TextOverflow.ellipsis,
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
          minimumSize: const Size(44, 40),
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
