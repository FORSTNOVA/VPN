part of '../main.dart';

/// System protection state, selected route and traffic controls.
extension _ConnectPage on _HomePageState {
  bool get _androidOverview => defaultTargetPlatform == TargetPlatform.android;
  bool get _windowsOverview => defaultTargetPlatform == TargetPlatform.windows;
  bool get _supportsLanProxy => _windowsOverview || _androidOverview;

  Future<void> _editSocksPort() async {
    final minPort = _androidOverview ? 1024 : 1;
    final form = GlobalKey<FormState>();
    var input = _socksPort == 0 ? '' : '$_socksPort';
    final port = await showDialog<int>(
      context: context,
      builder: (dialog) {
        void save() {
          if (form.currentState!.validate()) {
            Navigator.pop(dialog, input.trim().isEmpty ? 0 : int.parse(input.trim(), radix: 10));
          }
        }

        return AlertDialog(
          title: const Text('代理端口（HTTP / SOCKS5）'),
          content: Form(
            key: form,
            child: TextFormField(
              initialValue: input,
              autofocus: true,
              keyboardType: TextInputType.number,
              decoration: const InputDecoration(
                labelText: '本地端口',
                helperText: '留空自动分配；固定端口在重连和重启后生效。',
              ),
              onChanged: (value) => input = value,
              onFieldSubmitted: (_) => save(),
              validator: (value) {
                final text = (value ?? '').trim();
                if (text.isEmpty) return null;
                final n = int.tryParse(text, radix: 10);
                return n == null || n < minPort || n > 65535 ? '请输入 $minPort–65535' : null;
              },
            ),
          ),
          actions: [
            TextButton(
                onPressed: () => Navigator.pop(dialog),
                child: const Text('取消')),
            FilledButton(onPressed: save, child: const Text('保存')),
          ],
        );
      },
    );
    if (port != null && mounted) {
      await _setConnectionMode(_connectionMode, socksPort: port);
    }
  }

  PathBackups get _homeSpeedBackups =>
      _chainEnabled && _livePath.isEmpty ? (_chainBackups?[_chainName] ?? {}) : {};

  Widget _connectPage() => ListenableBuilder(listenable: Listenable.merge([_probes, _speeds]), builder: (_, __) => _overview());

  IconData get _statusIcon {
    if (_connectionChange != null || _recovering) return Icons.sync_rounded;
    if (_connectionIssue != null || (_connected && _blocked)) {
      return Icons.gpp_bad_outlined;
    }
    if (_protectedNow) return Icons.verified_user_outlined;
    return _connected
        ? Icons.pause_circle_outline
        : Icons.power_settings_new_rounded;
  }

  void _inspectCurrentRoute() {
    _goTo(_AppPage.checks);
    unawaited(_runTunChecks());
    WidgetsBinding.instance.addPostFrameCallback((_) {
      if (mounted && _page == _AppPage.checks) {
        Scrollable.ensureVisible(_tunSectionKey.currentContext!,
            alignment: .05);
      }
    });
  }

  Widget _overview() {
    final hops = _homeProbeHops;
    final speedPath = _speeds.key(hops, _homeSpeedBackups);
    final tunMode = _connectionMode == 'tun';
    final needsSetup = _subscriptionsLoaded &&
        !_connected &&
        !_chainEnabled &&
        !_busy &&
        _connectionIssue == null &&
        _nodes.isEmpty &&
        _savedSubscriptionUrl.isEmpty &&
        _savedSubscriptions.isEmpty;

    final (brief, color, _) = _connectionStatus;
    final changing = _connectionChange != null;
    final effective = !changing && _protectedNow;
    final labels = _displayLabels;
    final List<String> path;
    if (_connected && _livePath.isNotEmpty) {
      path = _livePath;
    } else if (_connected && _activeNode.isNotEmpty) {
      path = labels.containsKey(_activeNode)
          ? [_activeNode]
          : _nodeLabel(_activeNode).split(' → ');
    } else if (_chainEnabled && _chainHops.isNotEmpty) {
      path = _chainHops;
    } else {
      path = [_connected ? '正在选择节点…' : (_selectedNode ?? '自动选择')];
    }
    final route = _PathSurface(
      stateLabel: effective ? '当前线路' : '已选线路',
      stateColor: color,
      hops: [for (final node in path) labels[node] ?? node],
      regionLabel: _activeRegion.isNotEmpty
          ? _activeRegion
          : (_lockedRegion.isNotEmpty ? '锁定 $_lockedRegion' : '未锁定'),
      connected: effective,
      onTapNode: () => _goTo(_AppPage.nodes),
      onTapRegion: () => _goTo(_AppPage.region),
      stats: [
        (
          '出口',
          exitAddressLabel(
              ipv4: _diagnose?.egress.ipv4 ?? '',
              ipv4Error: _diagnose?.egress.error ?? '')
        ),
        ('真连接延迟', _probes.label(hops) ?? '未测'),
        (
          '下行带宽',
          _speeds.label(speedPath) ??
              (_connectedSpeedPath == speedPath && _speed != null
                  ? speedLabel(_speed!.downMbps)
                  : '未测')
        ),
        ('锁定地区', _lockedRegion.isEmpty ? '未锁定' : _lockedRegion),
        ('候选节点', '$_poolSize'),
        ('选路模式', _routeModeLabel),
      ],
    );
    final command = _PowerSwitchHero(
      connected: _connected,
      effective: effective,
      changing: changing,
      stateColor: color,
      setup: needsSetup
          ? (
              importLink: () => _goTo(_AppPage.subscription),
              add: _showAddNodeDialog,
            )
          : null,
      stateLabel: needsSetup
          ? '配置第一条线路'
          : !effective
              ? brief
              : protectionStateLabel(
                  connected: _connected,
                  blocked: _blocked,
                  mode: _connectionMode,
                  tunActive: _tunActive,
                  proxyEnabled: _proxyEnabled,
                ),
      statusIcon: _statusIcon,
      busy: _busy,
      serviceReady: _serviceReady,
      probe: _ControlGrid.actions(children: [
        hops.isEmpty
            ? Tooltip(
                message: '选择具体节点或连接后可测当前路径',
                child: TextButton.icon(
                    onPressed: null,
                    icon: const Icon(TerminalIcons.latency, size: 18),
                    label: const Text('测试真连接延迟')),
              )
            : PathProbeButton(
                book: _probes.forBackups(_homeSpeedBackups),
                hops: hops,
                title: '测试真连接延迟',
                icon: const Icon(TerminalIcons.latency, size: 18),
              ),
        PathSpeedButton(
          book: _speeds,
          hops: hops,
          backups: _homeSpeedBackups,
          icon: const Icon(TerminalIcons.speed, size: 18),
        ),
        _chainShortcut(),
        TextButton.icon(
          onPressed: () => _goTo(_AppPage.checks),
          icon: const Icon(TerminalIcons.tools, size: 18),
          label: const Text('诊断与工具'),
        ),
      ]),
      onToggle: _toggleConnection,
      statusDetail: switch (_connectionChange) {
        _ConnectionChange.start => '正在建立所选线路，完成后将更新接管状态。',
        _ConnectionChange.stop => '正在释放连接并恢复网络设置。',
        null when needsSetup => '导入已有订阅，或手动添加一个节点。',
        null when _recovering => '正在尝试恢复隧道。',
        null when _chainIssue != null => '代理链转发异常，请检查当前路径。',
        null when _connectionIssue != null => '请查看连接诊断记录，确认故障原因后重新连接。',
        null => protectionStateDetail(
            connected: _connected,
            blocked: _blocked,
            mode: _connectionMode,
            tunActive: _tunActive,
            proxyEnabled: _proxyEnabled,
          ),
      },
    );
    final sideBySide = !needsSetup &&
        Tokens.contentWidth(context) >= 884 &&
        MediaQuery.textScalerOf(context).scale(14) <= 16;
    return _PageBody(children: [
      command,
      if (_connectionIssue case final issue?) ...[
        const SizedBox(height: 12),
        _Notice(
          text: issue,
          kind: _recovering ? _NoticeKind.warn : _NoticeKind.bad,
          action: _chainIssue != null &&
                  _connectionMode != 'system-proxy' &&
                  !_recovering
              ? TextButton.icon(
                  onPressed:
                      _busy || _checkingRoute ? null : _inspectCurrentRoute,
                  icon: const Icon(Icons.fact_check_outlined, size: 18),
                  label: Text(_checkingRoute ? '正在检查路径…' : '检查当前路径'),
                )
              : TextButton(
                  onPressed: () => _goTo(_AppPage.checks),
                  child: const Text('查看诊断'),
                ),
        ),
      ],
      // Keep recovery actions visible before route details and telemetry.
      if (_blocked) ...[
        const SizedBox(height: 14),
        _Notice(
          kind: _NoticeKind.bad,
          text: '受保护流量已阻断：${_blockReason.isEmpty ? '同地区没有可用节点' : _blockReason}。'
              'SmartVPN 正在等待同地区节点恢复，不会跨地区直连。',
          action: TextButton(
            onPressed: () => _goTo(_AppPage.region),
            child: const Text('查看保护策略'),
          ),
        ),
      ] else if (_health?.sweepNote.isNotEmpty ?? false) ...[
        const SizedBox(height: 14),
        _Notice(
          kind: _NoticeKind.warn,
          text: _health!.sweepNote,
          action: TextButton(
            onPressed: () => _goTo(_AppPage.region),
            child: const Text('查看保护策略'),
          ),
        ),
      ],
      if (_connectionMode == 'system-proxy' &&
          _connected &&
          !_proxyEnabled) ...[
        const SizedBox(height: 14),
        _Notice(
          kind: _NoticeKind.warn,
          text: 'Windows 系统代理已关闭或被其他程序修改，浏览器可能未经过 SmartVPN。',
          action: TextButton(
            onPressed: _busy ? null : _reapplyProxy,
            child: const Text('重新启用'),
          ),
        ),
      ],

      if (!needsSetup) const SizedBox(height: 16),
      if (sideBySide)
        Row(crossAxisAlignment: CrossAxisAlignment.start, children: [
          Expanded(flex: 56, child: route),
          const SizedBox(width: 16),
          Expanded(flex: 44, child: _quickControls(tunMode)),
        ])
      else if (!needsSetup)
        route,
      if (_connected && _routeMode == 'fixed') ...[
        const SizedBox(height: 12),
        _Panel(child: _exitDetails()),
      ],
      ..._quotaWarnings(),

      if (_connected && _overviewTraffic.available) ...[
        const SizedBox(height: 14),
        _SessionTraffic(
          snapshot: _overviewTraffic,
          onOpen: () => _goTo(_AppPage.traffic),
        ),
      ],

      if (!sideBySide) ...[
        const SizedBox(height: 16),
        _quickControls(tunMode),
      ],
      const SizedBox(height: 14),
      _Panel(
        padding: EdgeInsets.zero,
        child: ExpansionTile(
            key: const PageStorageKey('system'),
            leading: const Icon(TerminalIcons.settings, size: 19),
            title: const Text('高级与系统设置', style: Tokens.section),
            childrenPadding: const EdgeInsets.fromLTRB(18, 0, 18, 18),
            expandedCrossAxisAlignment: CrossAxisAlignment.start,
            children: [
              if (Platform.isWindows || Platform.isAndroid)
                StartupTile(
                  android: Platform.isAndroid,
                  enabled: _startupEnabled,
                  onChanged: (enabled) => unawaited(_startupSetting(enabled)),
                  openVpnSettings: () => unawaited(_startupSetting()),
                ),
              if (_supportsLanProxy) _proxyPortTile(),
              if (_androidOverview)
                const Text(
                  '系统授权后由 VPN 接管流量。应用和网站按分流规则选择出口。',
                  style: Tokens.small,
                )
              else ...[
                Text(
                  tunMode
                      ? 'TUN 由内核创建虚拟网卡接管系统默认路由，不遵循系统代理的命令行及后台程序也会进入隧道。'
                      : '浏览器的 WebRTC 和 DNS 可能绕过系统代理。需要保护时，断开连接，选择「TUN 全设备」并开启防泄露。',
                  style: Tokens.small,
                ),
              ],
              const SizedBox(height: 12),
              if (_domesticWeb ||
                  !(_webRTCProtection || _dnsProtection) ||
                  !(tunMode || Platform.isAndroid))
                _chinaDirectRow(),
              if (!Platform.isAndroid && tunMode) ...[
                const SizedBox(height: 14),
                _tunReadiness(),
              ],
              Align(
                alignment: Alignment.centerLeft,
                child: TextButton.icon(
                  onPressed: () => showLicensePage(
                      context: context, applicationName: 'SmartVPN'),
                  icon: const Icon(TerminalIcons.logs, size: 16),
                  label: const Text('开源许可'),
                ),
              ),
            ]),
      ),
      if (Platform.isAndroid)
        Align(
          alignment: Alignment.centerLeft,
          child: TextButton.icon(
            style: TextButton.styleFrom(
              visualDensity: VisualDensity.compact,
              padding: EdgeInsets.zero,
              tapTargetSize: MaterialTapTargetSize.shrinkWrap,
            ),
            onPressed: _openGitHubRelease,
            icon: const Icon(Icons.open_in_new, size: 16),
            label: const Text('到 GitHub 查看更新'),
          ),
        ),
    ]);
  }

  Widget _proxyPortTile() {
    final String portLabel;
    if (_connected) {
      portLabel = '$_proxyBindHost:$_mixedPort · 断开后可修改';
    } else if (_socksPort == 0) {
      portLabel = _allowLan ? '自动分配（允许局域网 · 建议固定端口方便热点设备连接）' : '自动分配';
    } else {
      portLabel = '$_proxyBindHost:$_socksPort · 固定${_allowLan ? '（允许局域网）' : ''}';
    }
    return ListTile(
      contentPadding: EdgeInsets.zero,
      title: const Text('代理端口（HTTP / SOCKS5）'),
      subtitle: Column(
        mainAxisSize: MainAxisSize.min,
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Text(portLabel),
          if (_connected && _allowLan) ...[
            Text(_lanAddresses.isEmpty
                ? '当前没有可供设备连接的局域网 IPv4 地址'
                : '手机或热点设备可使用以下代理地址'),
            for (final ip in _lanAddresses)
              TextButton.icon(
                icon: const Icon(Icons.copy_outlined, size: 16),
                label: Text('$ip:$_mixedPort'),
                onPressed: () async {
                  final endpoint = '$ip:$_mixedPort';
                  await Clipboard.setData(ClipboardData(text: endpoint));
                  if (mounted) {
                    ScaffoldMessenger.of(context).showSnackBar(
                      SnackBar(content: Text('已复制代理地址 $endpoint')),
                    );
                  }
                },
              ),
            if (_windowsOverview && !_elevated)
              const Text('非管理员模式如热点设备无法连接，请在 Windows 防火墙放行该端口或切换管理员模式'),
          ],
        ],
      ),
      trailing: _connected ? null : const Icon(Icons.edit_outlined),
      onTap: _busy || _connected ? null : _editSocksPort,
    );
  }

  Widget _quickControls(bool tunMode) {
    final editable = !_busy && !_connected;
    final routes = _siteRoutes;
    final groups = _appGroups;
    return _Panel(
      child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
        const _SectionHeader(
          title: '快捷控制与分流',
          subtitle: 'CONTROLS',
          icon: TerminalIcons.settings,
        ),
        if (_connected)
          const Padding(
            padding: EdgeInsets.only(bottom: 8),
            child: Text('断开连接后可切换模式或修改分流。', style: Tokens.hint),
          ),
        if (_windowsOverview) ...[
          SizedBox(
            width: double.infinity,
            child: SegmentedButton<String>(
              segments: const [
                ButtonSegment(
                  value: 'system-proxy',
                  label: Text('系统代理'),
                  icon: Icon(Icons.language_rounded, size: 16),
                ),
                ButtonSegment(
                  value: 'tun',
                  label: Text('TUN 全设备'),
                  icon: Icon(Icons.vpn_lock_rounded, size: 16),
                ),
              ],
              selected: {_connectionMode},
              onSelectionChanged: !editable
                  ? null
                  : (selection) =>
                      unawaited(_setConnectionMode(selection.first)),
            ),
          ),
          const SizedBox(height: 8),
        ],
        _ControlGrid.routing(children: [
          if (_supportsLanProxy)
            _RoutingSetting(
              label: '允许局域网',
              tooltip: '允许局域网和热点设备通过本机代理端口（HTTP / SOCKS5）上网。',
              selected: _allowLan,
              connected: _connected,
              onChanged: editable
                  ? (value) =>
                      _setConnectionMode(_connectionMode, allowLan: value)
                  : null,
            ),
          if (tunMode || _androidOverview) ...[
            _RoutingSetting(
              label: '国内加速',
              tooltip:
                  '国内 TCP 和 UDP 按规则直连。B 站视频的 TCP（443、4483）和 QUIC（443）按域名选择 IPv4 或 IPv6。开启后同时启用 DNS 和 WebRTC 防泄露保护。',
              selected: _domesticWeb,
              connected: _connected,
              onChanged: editable
                  ? (value) =>
                      _setConnectionMode(_connectionMode, domesticWeb: value)
                  : null,
            ),
            _RoutingSetting(
              label: 'WebRTC 防泄露',
              tooltip: '限制常用 STUN 端口，拦截直连的 STUN 探测，其他 UDP 遵循分流规则。',
              selected: _webRTCProtection,
              connected: _connected,
              onChanged: editable
                  ? (value) => _setConnectionMode(_connectionMode,
                      webRTCProtection: value)
                  : null,
            ),
            _RoutingSetting(
              label: 'DNS 防泄露',
              tooltip: '国内名单走国内加密 DNS，其他域名经节点加密解析。',
              selected: _dnsProtection,
              connected: _connected,
              onChanged: editable
                  ? (value) =>
                      _setConnectionMode(_connectionMode, dnsProtection: value)
                  : null,
            ),
          ],
          OutlinedButton.icon(
            icon: const Icon(Icons.language_rounded, size: 16),
            label: Text(routes == null ? '网址分流' : '网址分流 (${routes.length})'),
            onPressed: editable && routes != null
                ? () async {
                    final result = await editSiteRoutes(context, routes,
                        _nodes.map((n) => n.name).toList(), _probes, _speeds,
                        nodeLabels: _displayLabels);
                    if (mounted && result != null) {
                      await _updateTunnelSettings({'siteRoutes': result});
                    }
                  }
                : null,
          ),
          OutlinedButton.icon(
            icon: const Icon(Icons.apps_rounded, size: 16),
            label: Text(groups == null
                ? '软件分组'
                : '软件分组 (${groups.where((g) => g['enabled'] == true).length}/${groups.length})'),
            onPressed: editable && groups != null
                ? () async {
                    final result = await editAppGroups(context, groups,
                        _nodes.map((n) => n.name).toList(), Platform.isAndroid,
                        probes: _probes,
                        speeds: _speeds,
                        nodeLabels: _displayLabels,
                        chains: _appGroupChains);
                    if (mounted && result != null) {
                      await _updateTunnelSettings({'appGroups': result});
                    }
                  }
                : null,
          ),
        ]),
      ]),
    );
  }

  Future<void> _openGitHubRelease() async {
    try {
      await _HomePageState._host.invokeMethod<void>('openGitHubRelease');
    } on PlatformException catch (error) {
      if (!mounted) return;
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(content: Text(error.message ?? '无法打开 GitHub 发布页')),
      );
    }
  }

  /// The country's own addresses going direct is what keeps a domestic site off
  /// the node. Without the list, every address a subscription does not name is
  /// carried abroad.
  Widget _chinaDirectRow() {
    final china = _chinaDirect;
    final settled = china.available && china.active;
    return Row(children: [
      Icon(
        settled
            ? Icons.check_circle_outline_rounded
            : Icons.info_outline_rounded,
        size: 16,
        color: settled ? Tokens.ok : Tokens.warn,
      ),
      const SizedBox(width: 10),
      Expanded(
        child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
          Text(chinaDirectLabel(china), style: Tokens.small),
          if (china.available && china.error.isNotEmpty)
            Text('更新失败：${china.error}', style: Tokens.hint),
          if (china.available && china.updatedAt.isNotEmpty)
            Text(
              '更新于 ${dayLabel(china.updatedAt)}'
              '${china.source.isEmpty ? '' : '　来源 ${china.source}'}',
              style: Tokens.hint,
            ),
        ]),
      ),
      OutlinedButton(
        onPressed: _busy || china.refreshing
            ? null
            : () => unawaited(_refreshChinaDirect()),
        child: Text(china.refreshing
            ? '获取中…'
            : (china.available ? '更新国内 IP 网段' : '获取国内 IP 网段')),
      ),
    ]);
  }

  /// TUN needs an administrator token and wintun.dll.
  Widget _tunReadiness() {
    if (_tunAvailable) {
      return const _Notice(
        kind: _NoticeKind.ok,
        text: '管理员权限与 wintun.dll 均已就绪，TUN 模式可以正常连接。',
      );
    }
    final needsElevation = !_elevated;
    final needsWintun = !(_tun?.wintun.installed ?? false);
    return _Notice(
      kind: _NoticeKind.warn,
      text: 'TUN 尚不可用：${_tunReason.isEmpty ? '前置条件未满足' : _tunReason}。',
      action: Wrap(spacing: 8, runSpacing: 6, children: [
        if (needsWintun)
          FilledButton.tonal(
            onPressed: _busy ? null : _downloadWintun,
            child: const Text('下载 wintun.dll'),
          ),
        if (needsElevation)
          FilledButton.tonal(
            onPressed: _busy ? null : _relaunchElevated,
            child: const Text('以管理员身份重启'),
          ),
        TextButton(
          onPressed: () => _goTo(_AppPage.subscription),
          child: const Text('内核高级设置'),
        ),
      ]),
    );
  }
}
