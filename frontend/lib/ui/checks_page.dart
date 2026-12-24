part of '../main.dart';

/// The Rhodes Island Diagnostic & Tools Suite (工具 / 检测).
/// Tests and proves connection health: exit IP, operator, DNS resolution path,
/// UDP STUN parity, target site reachability, path monitors, and TUN path checks.
extension _ChecksPage on _HomePageState {
  Future<void> _openBackupCenter() async {
    final result = await showDialog<String>(
      context: context,
      barrierDismissible: false,
      builder: (_) => BackupCenter(request: _request, connected: _connected),
    );
    if (!mounted || result == null) return;
    var message = '加密备份已保存并校验';
    if (result != 'export') {
      try {
        _probes.restore(const []);
        await _loadState();
        message = result == 'legacy'
            ? '已迁移，旧版保持不变。请核对订阅、前置和固定出口。'
            : '已恢复，可在备份与迁移中回滚';
      } catch (_) {
        message = '配置已恢复，界面重载失败。请重新打开客户端核对。';
      }
    }
    if (mounted) {
      ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text(message)));
    }
  }

  Widget _checksPage() {
    final hasTunnel = _connected && _connectionMode != 'system-proxy';
    return _PageBody(children: [
      if (hasTunnel) ...[
        _tunSection(),
        const SizedBox(height: 24),
      ],
      _stabilityEntry(),
      const SizedBox(height: 12),
      if (_tunnelHealth.isNotEmpty) ...[
        TunnelHealthCard(report: _tunnelHealth),
        TextButton.icon(
            onPressed: () => _openReplay(),
            icon: const Icon(Icons.timeline),
            label: const Text('故障回放与脱敏导出')),
        const SizedBox(height: 12),
      ],
      _Panel(
        child: ListTile(
          contentPadding: EdgeInsets.zero,
          leading: const Icon(Icons.enhanced_encryption_outlined,
              color: Tokens.cyan),
          trailing: const Icon(Icons.chevron_right),
          title: const Text('备份与迁移'),
          subtitle: const Text('加密导出、恢复预览和回滚'),
          onTap: _busy ? null : _openBackupCenter,
        ),
      ),
      const SizedBox(height: 12),
      _SectionHeader(
        title: '全面连接检测',
        subtitle: 'DIAGNOSTIC_SUITE',
        trailing: Wrap(
          spacing: 8,
          runSpacing: 6,
          children: [
            FilledButton.icon(
              onPressed: _diagnosing || !_serviceReady ? null : _runDiagnose,
              icon: const Icon(Icons.travel_explore_rounded, size: 16),
              label: Text(_diagnosing ? '检测中…' : '开始检测'),
            ),
            OutlinedButton.icon(
              onPressed: _diagnose == null ? null : _copyReport,
              icon: const Icon(Icons.copy_all_rounded, size: 16),
              label: const Text('复制报告'),
            ),
          ],
        ),
      ),
      const Text(
        '检查当前节点的出口地址、运营商、代理请求使用的 DNS 解析器、'
        'UDP 与 TCP 出口一致性，以及关键目标服务连通性。未连接时会临时启动内核进行探测。',
        style: Tokens.small,
      ),
      const SizedBox(height: 14),
      if (_diagnose == null)
        const _Panel(
          child: _EmptyState(
            text: '还没有检测结果。点击「开始检测」运行当前节点的完整网络诊断。',
          ),
        )
      else ...[
        _diagnoseNodeRow(_diagnose!),
        const SizedBox(height: 12),
        _egressPanel(_diagnose!),
        const SizedBox(height: 16),
        if (_diagnose!.quality.ipType.isNotEmpty) ...[
          _ipQualityPanel(_diagnose!),
          const SizedBox(height: 16),
        ],
        _dnsPanel(_diagnose!),
        const SizedBox(height: 16),
        _udpPanel(_diagnose!),
        const SizedBox(height: 16),
        _sitesPanel(_diagnose!),
      ],
      const SizedBox(height: 24),
      _routingPanel(),
      const SizedBox(height: 24),
      _pathCheckSection(),
      const SizedBox(height: 24),
      _speedSection(),
      if (!hasTunnel) ...[
        const SizedBox(height: 24),
        _tunSection(),
      ],
    ]);
  }

  Widget _diagnoseNodeRow(DiagnoseReport report) => Wrap(
        spacing: 10,
        runSpacing: 6,
        crossAxisAlignment: WrapCrossAlignment.center,
        children: [
          const Text('当前检测节点', style: Tokens.hint),
          Text(report.node.isEmpty ? '未知' : report.node,
              style: Tokens.body.copyWith(fontWeight: FontWeight.w700)),
          if (report.temporary)
            const _Badge(
              label: '临时测试内核',
              color: Tokens.inkMuted,
              tint: Tokens.idleTint,
            ),
        ],
      );

  /// Where the traffic exits and who operates the IP address.
  Widget _egressPanel(DiagnoseReport report) {
    final egress = report.egress;
    return Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
      const _SectionHeader(
        title: '出口信息',
        subtitle: 'EGRESS_IP',
      ),
      _Panel(
        child: Column(children: [
          _KeyValueRow(
            label: '出口 IPv4',
            value: egressAddressLabel(
                address: egress.ipv4, fallback: egress.error),
            valueColor: egress.ipv4.isEmpty ? Tokens.warn : Tokens.cyan,
            trailing: _Badge(
              label: egress.ipv4.isEmpty ? '未取得' : '可用',
              color: egress.ipv4.isEmpty ? Tokens.warn : Tokens.ok,
              tint: egress.ipv4.isEmpty ? Tokens.warnTint : Tokens.okTint,
              showDot: true,
            ),
          ),
          _KeyValueRow(
            label: '出口 IPv6',
            value: egress.ipv6.isEmpty ? '未取得（节点通常只有 IPv4 出口）' : egress.ipv6,
            valueColor: egress.ipv6.isEmpty ? Tokens.inkMuted : Tokens.cyan,
          ),
          _KeyValueRow(label: '实测地区', value: egressLocationLabel(egress)),
          _KeyValueRow(label: '运营商 / ASN', value: egressOperatorLabel(egress)),
        ]),
      ),
    ]);
  }

  /// IP quality, fraud risk score and leak detection panel.
  Widget _ipQualityPanel(DiagnoseReport report) {
    final quality = report.quality;
    final hasQuality = quality.ipType.isNotEmpty;
    return Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
      _SectionHeader(
        title: 'IP 质量与纯净度评估',
        subtitle: 'RISK_ANALYSIS',
        trailing: hasQuality
            ? _Badge(
                label: '风险评分：${quality.fraudScore}/100 · ${quality.riskLevel}',
                color: qualityRiskColor(quality),
                tint: Tokens.idleTint,
              )
            : null,
      ),
      _Panel(
        child: Column(children: [
          _KeyValueRow(
            label: 'IP 类型',
            value: quality.ipType.isEmpty ? '常规出口' : quality.ipType,
            trailing: quality.isHosting
                ? const _Badge(
                    label: '机房 IDC',
                    color: Tokens.inkMuted,
                    tint: Tokens.idleTint)
                : const _Badge(
                    label: '原生住宅', color: Tokens.ok, tint: Tokens.okTint),
          ),
          _KeyValueRow(
            label: '欺诈风险分',
            value: '${quality.fraudScore} 分（越低越纯净，0~100）',
            valueColor: qualityRiskColor(quality),
            trailing: _Badge(
              label: qualityRiskBadge(quality),
              color: qualityRiskColor(quality),
              tint: Tokens.idleTint,
            ),
          ),
          if (quality.isProxy ||
              quality.isVpn ||
              quality.isTor ||
              quality.isNative ||
              quality.isHosting) ...[
            const SizedBox(height: 6),
            Wrap(
              spacing: 6,
              runSpacing: 6,
              crossAxisAlignment: WrapCrossAlignment.center,
              children: [
                const Text('网络特征标签', style: Tokens.hint),
                if (quality.isNative)
                  const _Badge(
                      label: '原生 IP', color: Tokens.ok, tint: Tokens.okTint),
                if (quality.isHosting)
                  const _Badge(
                      label: '数据中心', color: Tokens.cyan, tint: Tokens.idleTint),
                if (quality.isProxy)
                  const _Badge(
                      label: '已知代理', color: Tokens.warn, tint: Tokens.warnTint),
                if (quality.isVpn)
                  const _Badge(
                      label: '商业 VPN',
                      color: Tokens.inkMuted,
                      tint: Tokens.idleTint),
                if (quality.isTor)
                  const _Badge(
                      label: 'Tor 节点',
                      color: Tokens.errorInk,
                      tint: Tokens.badTint),
              ],
            ),
          ],
          const SizedBox(height: 8),
          const Text(
            '整合自 IPCheck.ing / MyIP 架构：多源对比出口 ASN、住宅属性与 STUN/DNS 一致性，防范隐私泄露。',
            style: Tokens.hint,
          ),
        ]),
      ),
    ]);
  }

  /// DNS resolution path.
  Widget _dnsPanel(DiagnoseReport report) {
    final dns = report.dns;
    final known = dns.error.isEmpty && dns.resolver.isNotEmpty;
    return Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
      const _SectionHeader(
        title: 'DNS 解析出口',
        subtitle: 'DNS_RESOLVER',
      ),
      _Panel(
        child: Column(children: [
          _KeyValueRow(
            label: '解析器',
            value:
                known ? dns.resolver : (dns.error.isEmpty ? '未测出' : dns.error),
            valueColor: known ? Tokens.cyan : Tokens.warn,
          ),
          _KeyValueRow(
            label: '归属地',
            value: dns.geo.isEmpty ? '归属未知' : dns.geo,
          ),
          _KeyValueRow(
            label: '判定结论',
            value: dnsVerdictLabel(dns, report.egress.countryCode),
          ),
          const SizedBox(height: 8),
          const Text(
            '此项只比较代理请求的解析器与出口归属地。判断浏览器是否使用了本地运营商 DNS，请在同一浏览器复测。',
            style: Tokens.hint,
          ),
        ]),
      ),
    ]);
  }

  /// UDP / STUN datagram check.
  Widget _udpPanel(DiagnoseReport report) {
    final udp = report.udp;
    final relay = udp.relay;
    final relayKnown = relay != null;
    return Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
      const _SectionHeader(
        title: 'UDP / QUIC',
        subtitle: 'DATAGRAM_RELAY',
      ),
      _Panel(
        child: Column(children: [
          _KeyValueRow(
            label: 'UDP 中继',
            value: !relayKnown
                ? '未测出'
                : (relay.reachable
                    ? '可用，往返延迟 ${relay.latencyMs} ms'
                    : (relay.reason.isEmpty ? '不可用' : relay.reason)),
            valueColor: !relayKnown
                ? Tokens.warn
                : (relay.reachable ? Tokens.ok : Tokens.warn),
            trailing: _Badge(
              label: !relayKnown ? '未测出' : udpRelayLabel(relay.reachable),
              color: !relayKnown
                  ? Tokens.inkMuted
                  : udpRelayColor(relay.reachable),
              tint: Tokens.idleTint,
              showDot: true,
            ),
          ),
          _KeyValueRow(
            label: 'UDP 出口',
            value: udp.mapped.isEmpty
                ? (udp.error.isEmpty ? '未测出' : udp.error)
                : udp.mapped,
            valueColor: udp.mapped.isEmpty ? Tokens.warn : Tokens.cyan,
          ),
          _KeyValueRow(
            label: '节点 STUN 与 TCP 出口',
            value: udpVerdictLabel(udp),
          ),
          const SizedBox(height: 8),
          const Text(
            'STUN 探测经节点的 SOCKS5 中继发送。浏览器 WebRTC 可能走另一条路径，请用网页测试与当前出口对照。',
            style: Tokens.hint,
          ),
        ]),
      ),
    ]);
  }

  Widget _sitesPanel(DiagnoseReport report) => Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          _SectionHeader(
            title: '网站连通性',
            subtitle: 'TARGET_PROBES',
            trailing: _Badge(
              label: report.sites.isNotEmpty &&
                      report.sites.every((site) => site.state == 'skipped')
                  ? '未检测（出口不通）'
                  : '${report.sites.where((site) => site.state == 'ok').length}/${report.sites.length} 可访问',
              color: Tokens.inkMuted,
              tint: Tokens.idleTint,
            ),
          ),
          _Panel(
            child: Column(children: [
              for (final site in report.sites) _siteRow(site),
              const SizedBox(height: 6),
              const Text(
                '检测请求显式经由内核端口发起。绿色表示站点连通正常。',
                style: Tokens.hint,
              ),
            ]),
          ),
        ],
      );

  /// Target path monitor section.
  Widget _pathCheckSection() => Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          _SectionHeader(
            title: '定时通路检测',
            subtitle: 'PATH_MONITOR',
            trailing: Row(children: [
              Text(_pathChecks.enabled ? '已开启' : '已关闭', style: Tokens.hint),
              const SizedBox(width: 8),
              Switch(
                value: _pathChecks.enabled,
                onChanged: _pathSaving
                    ? null
                    : (value) => unawaited(_savePathChecks(PathChecks(
                          enabled: value,
                          intervalSec: _pathChecks.intervalSec,
                          targets: _pathChecks.targets,
                        ))),
              ),
            ]),
          ),
          const Text(
            '按间隔检测已勾选的目标。内置通路异常会触发复测，连续失败后按选路策略切换。'
            '如需限制出口地区，请先设置地区锁。自定义网址只记录结果。',
            style: Tokens.small,
          ),
          const SizedBox(height: 12),
          _Panel(
            child:
                Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
              Wrap(
                  spacing: 8,
                  runSpacing: 10,
                  crossAxisAlignment: WrapCrossAlignment.center,
                  children: [
                    const Text('巡检间隔', style: Tokens.hint),
                    const SizedBox(width: 10),
                    SizedBox(
                      width: 110,
                      child: TextField(
                        key: const PageStorageKey('pathInterval'),
                        controller: _pathInterval,
                        enabled: !_pathSaving,
                        decoration: const InputDecoration(suffixText: '秒'),
                      ),
                    ),
                    const SizedBox(width: 8),
                    OutlinedButton(
                      onPressed: _pathSaving
                          ? null
                          : () => unawaited(_applyPathInterval()),
                      child: const Text('应用'),
                    ),
                    OutlinedButton.icon(
                      onPressed: _busy || !_connected
                          ? null
                          : () => unawaited(_runPathChecksNow()),
                      icon: const Icon(Icons.play_arrow_rounded, size: 16),
                      label: const Text('立即检测一次'),
                    ),
                  ]),
              const SizedBox(height: 12),
              for (final target in _pathChecks.targets) _pathTargetRow(target),
              const SizedBox(height: 12),
              const Divider(),
              const SizedBox(height: 10),
              _pathTargetForm(),
              const SizedBox(height: 6),
              Text(
                '间隔允许范围 ${_pathLimits.minIntervalSec}–${_pathLimits.maxIntervalSec} 秒；'
                '最多支持 ${_pathLimits.maxTargets} 个监控目标。',
                style: Tokens.hint,
              ),
            ]),
          ),
          const SizedBox(height: 14),
          _pathStatusPanel(),
        ],
      );

  Widget _pathTargetForm() => LayoutBuilder(builder: (context, space) {
        final name = TextField(
          key: const PageStorageKey('pathLabel'),
          controller: _pathLabel,
          enabled: !_pathSaving,
          textInputAction: TextInputAction.next,
          decoration: const InputDecoration(labelText: '名称（可选）'),
        );
        final url = TextField(
          key: const PageStorageKey('pathURL'),
          controller: _pathURL,
          enabled: !_pathSaving,
          keyboardType: TextInputType.url,
          decoration: const InputDecoration(
            labelText: '自定义检测网址',
            hintText: 'https://…',
          ),
        );
        final add = FilledButton.tonal(
          onPressed: _pathSaving ? null : () => unawaited(_addPathTarget()),
          child: const Text('添加'),
        );
        if (space.maxWidth < 36 * MediaQuery.textScalerOf(context).scale(14)) {
          return Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            spacing: 12,
            children: [name, url, add],
          );
        }
        return Row(spacing: 10, children: [
          Flexible(flex: 2, child: name),
          Expanded(flex: 3, child: url),
          add,
        ]);
      });

  Widget _pathStatusPanel() => _Panel(
        child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
          Wrap(
              alignment: WrapAlignment.spaceBetween,
              crossAxisAlignment: WrapCrossAlignment.center,
              spacing: 10,
              runSpacing: 6,
              children: [
                const Text('上轮检测状态',
                    style:
                        TextStyle(fontSize: 13, fontWeight: FontWeight.w700)),
                if (_pathStatus.running)
                  const _Badge(
                      label: '巡检中', color: Tokens.ok, tint: Tokens.okTint)
                else
                  const _Badge(
                      label: '空闲待命',
                      color: Tokens.inkMuted,
                      tint: Tokens.idleTint),
              ]),
          const SizedBox(height: 10),
          if (!_pathStatus.hasRun)
            const Text('还没有检测记录。开启后会按间隔自动运行。', style: Tokens.hint)
          else ...[
            Text('上次检测时间：${dayLabel(_pathStatus.at)}', style: Tokens.small),
            if (_pathStatus.activeNode.isNotEmpty)
              Text('检测节点：${_pathStatus.activeNode}', style: Tokens.small),
            if (_pathStatus.failures.isNotEmpty)
              Padding(
                padding: const EdgeInsets.only(top: 4),
                child: Text('异常目标：${_pathStatus.failures.join(', ')}',
                    style: const TextStyle(
                        fontSize: 12.5, color: Tokens.errorInk)),
              ),
            if (_pathStatus.switched.isNotEmpty)
              Padding(
                padding: const EdgeInsets.only(top: 4),
                child: Text('容灾切换：${_pathStatus.switched.join(' → ')}',
                    style: const TextStyle(fontSize: 12.5, color: Tokens.warn)),
              ),
            if (_pathStatus.retryAt.isNotEmpty)
              Padding(
                padding: const EdgeInsets.only(top: 4),
                child: Text(
                    '下次重试：${dayLabel(_pathStatus.retryAt)}${_pathStatus.retryMode.isNotEmpty ? ' (${_pathStatus.retryMode})' : ''}',
                    style: Tokens.hint),
              ),
            if (_pathStatus.note.isNotEmpty) ...[
              const SizedBox(height: 4),
              Text(_pathStatus.note,
                  style: TextStyle(
                      fontSize: 12.5,
                      color: _pathStatus.alert.isNotEmpty
                          ? Tokens.warn
                          : Tokens.ok)),
            ],
            if (_pathStatus.alert.isNotEmpty) ...[
              const SizedBox(height: 6),
              _Notice(kind: _NoticeKind.warn, text: _pathStatus.alert),
            ],
          ],
        ]),
      );

  Widget _pathTargetRow(PathTarget target) => Padding(
        padding: const EdgeInsets.symmetric(vertical: 4),
        child: Row(children: [
          Checkbox(
            value: target.enabled,
            visualDensity: VisualDensity.compact,
            onChanged: _pathSaving ? null : (_) => _togglePathTarget(target),
          ),
          Expanded(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text(target.label,
                    style: const TextStyle(
                        fontSize: 13, fontWeight: FontWeight.w600)),
                Text(target.url,
                    overflow: TextOverflow.ellipsis, style: Tokens.hint),
              ],
            ),
          ),
          if (!target.builtin)
            _AkHoverIconButton(
              padding: EdgeInsets.zero,
              size: 16,
              tooltip: '删除此网址',
              color: Tokens.errorInk,
              onPressed: _pathSaving ? null : () => _removePathTarget(target),
              icon: const Icon(Icons.delete_outline_rounded, size: 16),
            ),
        ]),
      );

  /// Throughput speed test section.
  Widget _speedSection() => Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          _SectionHeader(
            title: '网速检测',
            subtitle: 'THROUGHPUT_TEST',
            trailing: FilledButton.tonalIcon(
              onPressed: _speedRunning || _port == null ? null : _runSpeedTest,
              icon: const Icon(Icons.speed_rounded, size: 16),
              label: Text(_speedRunning ? '测速中…' : '开始测速'),
            ),
          ),
          const Text(
            '通过当前选定节点连接 Cloudflare 节点进行多路吞吐测量。'
            '测速将消耗真实流量：选择下载额度上限，上传按其三分之一并发测试，单向测试最长 10 秒。',
            style: Tokens.small,
          ),
          const SizedBox(height: 12),
          SegmentedButton<int>(
            segments: const [
              ButtonSegment(value: 10, label: Text('10 MB')),
              ButtonSegment(value: 30, label: Text('30 MB')),
              ButtonSegment(value: 100, label: Text('100 MB')),
            ],
            selected: {_speedMegaBytes},
            onSelectionChanged: _speedRunning
                ? null
                : (selection) =>
                    _refresh(() => _speedMegaBytes = selection.first),
          ),
          const SizedBox(height: 12),
          _Panel(
            child: _speed == null
                ? const _EmptyState(text: '还没有测速结果。选好大小后点「开始测速」。')
                : Column(children: [
                    _KeyValueRow(
                      label: '下行带宽',
                      value: speedLabel(_speed!.downMbps),
                      valueColor:
                          _speed!.downMbps > 0 ? Tokens.ok : Tokens.warn,
                    ),
                    _KeyValueRow(
                      label: '上行带宽',
                      value: speedLabel(_speed!.upMbps),
                      valueColor: _speed!.upMbps > 0 ? Tokens.ok : Tokens.warn,
                    ),
                    _KeyValueRow(
                      label: '消耗流量',
                      value: speedDetailLabel(_speed!),
                    ),
                    _KeyValueRow(label: '测试目标', value: _speed!.target),
                    if (_speed!.error.isNotEmpty) ...[
                      const SizedBox(height: 10),
                      _Notice(kind: _NoticeKind.warn, text: _speed!.error),
                    ],
                  ]),
          ),
        ],
      );

  /// TUN route inspection section.
  Widget _tunSection() => Column(
        key: _tunSectionKey,
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          _SectionHeader(
            title: _androidOverview ? 'VPN 路径检查' : 'TUN 路径检查',
            subtitle: 'ROUTING_INTEGRITY',
            trailing: OutlinedButton.icon(
              onPressed: _busy || _checkingRoute || !_serviceReady
                  ? null
                  : _runTunChecks,
              icon: const Icon(Icons.fact_check_outlined, size: 16),
              label: Text(_checkingRoute ? '正在检查路径…' : '检查路径'),
            ),
          ),
          Text(
            _androidOverview
                ? '检查 VPN 隧道是否已建立，再通过当前代理线路发送 HTTPS 请求，验证能否收到响应。'
                : '检查系统和内核的出口是否一致，以及虚拟网卡、默认路由、DNS 劫持和节点直连排除配置。',
            style: Tokens.small,
          ),
          const SizedBox(height: 12),
          if (_checkingRoute)
            _Panel(
              child: Semantics(
                liveRegion: true,
                child: const Text('正在等待检查结果，可返回总览断开连接。', style: Tokens.body),
              ),
            )
          else if (_routeCheckError case final error?)
            _Notice(kind: _NoticeKind.bad, text: error)
          else if (_tunChecks.isEmpty)
            _Panel(
              child: _EmptyState(
                text: _androidOverview
                    ? (_connected ? '点击「检查路径」验证当前线路。' : '连接 VPN 后即可检查代理线路。')
                    : _connectionMode != 'tun'
                        ? '路径检查只在 TUN 模式连接后才有意义。当前是系统代理模式。'
                        : (_connected
                            ? '还没有检查结果。点击「检查路径」运行一次。'
                            : '路径检查只在 TUN 模式连接后才有意义。当前是 TUN 模式，但还没有连接。'),
                actionLabel: _androidOverview || _connectionMode == 'tun'
                    ? null
                    : '切换到 TUN',
                onAction: _androidOverview || _connectionMode == 'tun'
                    ? null
                    : () => _goTo(_AppPage.connect),
              ),
            )
          else
            _Panel(
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  for (final check in _tunChecks) _tunCheckRow(check),
                  const SizedBox(height: 6),
                  Text(
                    _androidOverview
                        ? '验证使用当前代理出站。单独配置的应用或网站分流规则需分别检查。'
                        : _tunChecksActive
                        ? '出口一致表示本次检查使用了相同出口。请结合路由和排除配置判断其他应用的路径。'
                        : '当前不是 TUN 模式或尚未连接，以上显示为前置环境状态。',
                    style: Tokens.hint,
                  ),
                ],
              ),
            ),
        ],
      );

  Widget _siteRow(SiteCheck site) {
    final color = siteStateColor(site.state);
    final identity = Row(mainAxisSize: MainAxisSize.min, spacing: 8, children: [
      Icon(
          site.state == 'ok'
              ? Icons.check_circle_rounded
              : Icons.info_outline_rounded,
          size: 18,
          color: color),
      Flexible(
          child: Text(site.name,
              style: Tokens.body.copyWith(fontWeight: FontWeight.w700))),
    ]);
    final result = Wrap(
      spacing: 12,
      runSpacing: 4,
      crossAxisAlignment: WrapCrossAlignment.center,
      children: [
        Text(siteStateLabel(site.state),
            style: Tokens.small.copyWith(color: color)),
        if (site.latencyMs > 0)
          Text('${site.latencyMs} ms',
              style: Tokens.number.copyWith(color: Tokens.cyan)),
        if (site.httpCode > 0)
          Text('HTTP ${site.httpCode}', style: Tokens.hint),
      ],
    );
    final detail = Text(site.detail, style: Tokens.hint);
    return Padding(
      padding: const EdgeInsets.symmetric(vertical: 8),
      child: LayoutBuilder(builder: (context, space) {
        if (space.maxWidth < 44 * MediaQuery.textScalerOf(context).scale(14)) {
          return Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            spacing: 5,
            children: [identity, result, if (site.detail.isNotEmpty) detail],
          );
        }
        return Row(spacing: 14, children: [
          Expanded(flex: 2, child: identity),
          Expanded(flex: 3, child: detail),
          Expanded(flex: 3, child: result),
        ]);
      }),
    );
  }

  Widget _tunCheckRow(TunCheck check) => Padding(
        padding: const EdgeInsets.symmetric(vertical: 10),
        child: LayoutBuilder(builder: (context, space) {
          final compact = space.maxWidth <
              480 * MediaQuery.textScalerOf(context).scale(14) / 14;
          final label = Text(check.name,
              style: Tokens.body.copyWith(fontWeight: FontWeight.w700));
          final detail =
              Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
            Text(check.detail, style: Tokens.small),
            if (check.value.isNotEmpty) Text(check.value, style: Tokens.number),
          ]);
          final badge = _Badge(
            label: tunCheckLabel(check.state),
            color: tunCheckColor(check.state),
            tint: Tokens.idleTint,
            showDot: true,
          );
          if (compact) {
            return Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Wrap(
                      spacing: 8,
                      runSpacing: 4,
                      crossAxisAlignment: WrapCrossAlignment.center,
                      children: [label, badge]),
                  const SizedBox(height: 6),
                  detail,
                ]);
          }
          return Row(
              crossAxisAlignment: CrossAxisAlignment.start,
              spacing: 14,
              children: [
                SizedBox(width: 150, child: label),
                Expanded(child: detail),
                badge,
              ]);
        }),
      );
}
