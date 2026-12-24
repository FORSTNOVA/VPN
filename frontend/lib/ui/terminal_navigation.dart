part of '../main.dart';

extension _TerminalNavigation on _HomePageState {
  static const _digits = [
    LogicalKeyboardKey.digit1,
    LogicalKeyboardKey.digit2,
    LogicalKeyboardKey.digit3,
    LogicalKeyboardKey.digit4,
    LogicalKeyboardKey.digit5,
    LogicalKeyboardKey.digit6,
    LogicalKeyboardKey.digit7,
  ];

  void _findNode() {
    if (_page != _AppPage.nodes) _goTo(_AppPage.nodes);
    WidgetsBinding.instance.addPostFrameCallback((_) {
      if (!mounted || _page != _AppPage.nodes) return;
      _nodeFocus.requestFocus();
      _nodeSearch.selection =
          TextSelection(baseOffset: 0, extentOffset: _nodeSearch.text.length);
      Scrollable.ensureVisible(_nodeSearchKey.currentContext!);
    });
    WidgetsBinding.instance.ensureVisualUpdate();
  }

  void _backToOverview() {
    if (_page == _AppPage.nodes && _nodeFocus.hasFocus) {
      if (_nodeSearch.text.isNotEmpty) {
        _clearNodeSearch();
      } else {
        _shellFocus.requestFocus();
      }
    } else {
      _goTo(_AppPage.connect);
    }
  }

  Widget _shell() {
    final width = MediaQuery.sizeOf(context).width;
    final railWidth = Tokens.navigationWidth(width);
    final mobile = railWidth == 0;
    final home = _page == _AppPage.connect;
    return PopScope<Object?>(
      canPop: home,
      onPopInvokedWithResult: (didPop, _) {
        if (!didPop && !home) _backToOverview();
      },
      child: CallbackShortcuts(
        bindings: {
          for (final page in _AppPage.values)
            SingleActivator(_digits[page.index], control: true): () =>
                _goTo(page),
          const SingleActivator(LogicalKeyboardKey.keyF, control: true):
              _findNode,
          if (!home)
            const SingleActivator(LogicalKeyboardKey.escape): _backToOverview,
        },
        child: Focus(
          autofocus: true,
          focusNode: _shellFocus,
          child: Scaffold(
            bottomNavigationBar: mobile ? _buildMobileBottomBar() : null,
            body: SafeArea(
              child: Row(
                crossAxisAlignment: CrossAxisAlignment.stretch,
                children: [
                  if (!mobile) _rail(railWidth),
                  Expanded(
                      key: const ValueKey('detail'), child: _detail(mobile)),
                ],
              ),
            ),
          ),
        ),
      ),
    );
  }

  Widget _buildMobileBottomBar() {
    const mainPages = [
      _AppPage.connect,
      _AppPage.nodes,
      _AppPage.subscription,
      _AppPage.traffic
    ];
    final index = mainPages.indexOf(_page);

    return Container(
      decoration: const BoxDecoration(
        color: Tokens.rail,
        border: Border(top: BorderSide(color: Tokens.hairline, width: 1)),
      ),
      child: NavigationBar(
        selectedIndex: index < 0 ? mainPages.length : index,
        height: 66,
        backgroundColor: Colors.transparent,
        animationDuration: MediaQuery.disableAnimationsOf(context)
            ? Duration.zero
            : const Duration(milliseconds: 160),
        elevation: 0,
        surfaceTintColor: Colors.transparent,
        indicatorColor: Tokens.yellow,
        indicatorShape: const BeveledRectangleBorder(
          borderRadius: BorderRadius.only(topRight: Radius.circular(7)),
        ),
        onDestinationSelected: (position) {
          if (position == mainPages.length) {
            _showMobileMoreSheet();
          } else {
            _goTo(mainPages[position]);
          }
        },
        destinations: [
          for (final page in mainPages)
            NavigationDestination(icon: Icon(page.icon), label: page.label),
          const NavigationDestination(
            icon: Icon(TerminalIcons.more),
            label: '更多',
          ),
        ],
      ),
    );
  }

  void _showMobileMoreSheet() {
    showModalBottomSheet<void>(
      context: context,
      isScrollControlled: true,
      useSafeArea: true,
      backgroundColor: Tokens.surfaceElevated,
      shape: const BeveledRectangleBorder(
        borderRadius: BorderRadius.only(topRight: Radius.circular(12)),
      ),
      builder: (context) => SafeArea(
        child: SingleChildScrollView(
          padding: const EdgeInsets.fromLTRB(16, 12, 16, 20),
          child: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Center(
                child: Container(
                  width: 36,
                  height: 4,
                  margin: const EdgeInsets.only(bottom: 16),
                  decoration: BoxDecoration(
                    color: Tokens.hairlineBright,
                    borderRadius: BorderRadius.circular(2),
                  ),
                ),
              ),
              const _SectionHeader(
                title: '更多功能与扩展',
                subtitle: 'EXTENSIONS',
                icon: TerminalIcons.terminal,
              ),
              const SizedBox(height: 14),
              LayoutBuilder(builder: (context, constraints) {
                const gap = 8.0;
                final large = MediaQuery.textScalerOf(context).scale(14) > 18;
                final width = large || constraints.maxWidth < 314
                    ? constraints.maxWidth
                    : (constraints.maxWidth - gap) / 2;
                return Wrap(spacing: gap, runSpacing: gap, children: [
                  for (final (page, title, subtitle) in [
                    (
                      _AppPage.region,
                      '保护策略',
                      ValueListenableBuilder<String>(
                        valueListenable: _regionLock,
                        builder: (context, region, child) => Text(
                            region.isEmpty ? '未锁定' : '已锁定 $region',
                            style: Tokens.hint),
                      )
                    ),
                    (
                      _AppPage.checks,
                      '工具',
                      const Text('诊断 · 定时通路检测', style: Tokens.hint)
                    ),
                    (
                      _AppPage.logs,
                      '日志中心',
                      const Text('连接与内核日志', style: Tokens.hint)
                    ),
                  ])
                    SizedBox(
                      width: page == _AppPage.region
                          ? constraints.maxWidth
                          : width,
                      child: OutlinedButton(
                        style: OutlinedButton.styleFrom(
                          alignment: Alignment.centerLeft,
                          padding: const EdgeInsets.all(12),
                        ),
                        onPressed: () {
                          Navigator.pop(context);
                          _goTo(page);
                        },
                        child: Column(
                          crossAxisAlignment: CrossAxisAlignment.start,
                          children: [
                            Row(children: [
                              Icon(page.icon,
                                  size: 18,
                                  color: page == _AppPage.checks
                                      ? Tokens.cyan
                                      : Tokens.yellow),
                              const SizedBox(width: 8),
                              Expanded(child: Text(title)),
                            ]),
                            const SizedBox(height: 4),
                            subtitle,
                          ],
                        ),
                      ),
                    ),
                ]);
              }),
              if (_windowsOverview) ...[
                const Divider(height: 18),
                SwitchListTile(
                  dense: true,
                  contentPadding: const EdgeInsets.symmetric(horizontal: 4),
                  secondary: Container(
                    padding: const EdgeInsets.all(8),
                    decoration: BoxDecoration(
                      color: Tokens.surface,
                      borderRadius: BorderRadius.circular(Tokens.radiusBadge),
                      border: Border.all(color: Tokens.hairline),
                    ),
                    child: Icon(
                      _desktopPetEnabled
                          ? Icons.pets_rounded
                          : Icons.pets_outlined,
                      size: 18,
                      color:
                          _desktopPetEnabled ? Tokens.yellow : Tokens.inkMuted,
                    ),
                  ),
                  title: const Text('阿米娅桌面助手',
                      style:
                          TextStyle(fontSize: 14, fontWeight: FontWeight.w600)),
                  subtitle: Text(_desktopPetEnabled ? '已在桌面常驻' : '已关闭桌面显示',
                      style: Tokens.hint),
                  value: _desktopPetEnabled,
                  onChanged: (val) {
                    _configureDesktopPet(enabled: val);
                    Navigator.pop(context);
                  },
                ),
                Padding(
                  padding: const EdgeInsets.only(left: 4),
                  child: TextButton.icon(
                    onPressed: () {
                      Navigator.pop(context);
                      _showDesktopPetSettings();
                    },
                    icon: const Icon(Icons.tune_rounded, size: 16),
                    label: const Text('桌宠缩放与行为设置'),
                  ),
                ),
              ],
            ],
          ),
        ),
      ),
    );
  }

  Widget _rail(double width) {
    final compact = width == Tokens.compactRailWidth;
    return Container(
      width: width,
      decoration: const BoxDecoration(
        color: Tokens.rail,
        border: Border(right: BorderSide(color: Tokens.hairline)),
      ),
      child: SingleChildScrollView(
        primary: false,
        child:
            Column(crossAxisAlignment: CrossAxisAlignment.stretch, children: [
          Padding(
            padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 21),
            child: compact
                ? Center(
                    child: Semantics(
                        label: 'SmartVPN',
                        child: const SizedBox.square(
                            dimension: 32,
                            child: CustomPaint(painter: _BeaconPainter()))))
                : const _TerminalBrand(),
          ),
          const Divider(),
          const SizedBox(height: 14),
          for (final page in _AppPage.values) ...[
            if (page == _AppPage.region)
              const Padding(
                  padding: EdgeInsets.symmetric(horizontal: 14, vertical: 10),
                  child: Divider()),
            _TerminalNavItem(
              page: page,
              compact: compact,
              selected: page == _page,
              count: switch (page) {
                _AppPage.nodes when _nodes.isNotEmpty => '${_nodes.length}',
                _AppPage.region when _lockedRegion.isNotEmpty => '$_poolSize',
                _ => null,
              },
              onTap: () => _goTo(page),
            ),
          ],
          const SizedBox(height: 14),
          const Divider(),
          if (_windowsOverview)
            Padding(
              padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 8),
              child: Row(
                mainAxisAlignment: MainAxisAlignment.center,
                children: [
                  if (!compact)
                    Expanded(
                      child: TextButton.icon(
                        onPressed: () =>
                            _configureDesktopPet(enabled: !_desktopPetEnabled),
                        style: TextButton.styleFrom(
                          alignment: Alignment.centerLeft,
                          foregroundColor: _desktopPetEnabled
                              ? Tokens.yellow
                              : Tokens.inkMuted,
                        ),
                        icon: Icon(
                            _desktopPetEnabled
                                ? Icons.pets_rounded
                                : Icons.pets_outlined,
                            size: 16),
                        label: Text(
                            _desktopPetEnabled ? '阿米娅桌宠 开启' : '阿米娅桌宠 关闭',
                            style: const TextStyle(fontSize: 12)),
                      ),
                    ),
                  IconButton(
                    tooltip: '桌宠设置',
                    onPressed: _showDesktopPetSettings,
                    icon: const Icon(Icons.tune_rounded, size: 19),
                  ),
                ],
              ),
            ),
          if (!compact)
            Padding(
              padding: const EdgeInsets.fromLTRB(20, 12, 14, 20),
              child: Text(
                _connected ? '内核运行中 · $_proxyBindHost:$_mixedPort' : '内核待命',
                style: Tokens.hint,
              ),
            ),
        ]),
      ),
    );
  }

  Widget _pageAccessory(bool mobile) {
    if (_page != _AppPage.connect) {
      final (label, color, tint) = _connectionStatus;
      return Tooltip(
        message: '返回总览',
        child: TextButton(
          onPressed: () => _goTo(_AppPage.connect),
          style: TextButton.styleFrom(
              foregroundColor: color,
              padding: EdgeInsets.zero,
              minimumSize: const Size(48, 48)),
          child: Container(
            color: tint,
            padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 5),
            child: Row(mainAxisSize: MainAxisSize.min, children: [
              _StatusDot(color: color, size: 6),
              const SizedBox(width: 7),
              Flexible(
                  child: Text(label,
                      style: Tokens.small.copyWith(
                          height: 1.2,
                          fontWeight: FontWeight.w700,
                          color: color))),
              const Icon(Icons.chevron_right, size: 16),
            ]),
          ),
        ),
      );
    }
    if (mobile || MediaQuery.textScalerOf(context).scale(14) > 18) {
      return IconButton(
          tooltip: '搜索线路',
          onPressed: _findNode,
          icon: const Icon(TerminalIcons.search, size: 21));
    }
    return TextButton.icon(
      onPressed: _findNode,
      style: TextButton.styleFrom(foregroundColor: Tokens.inkMuted),
      icon: const Icon(TerminalIcons.search, size: 17),
      label: const Text('搜索线路    Ctrl + F', style: Tokens.small),
    );
  }

  Widget _detail(bool mobile) {
    final narrow = Tokens.compactContent(context);
    final padding = narrow ? 14.0 : 28.0;
    return Column(children: [
      ColoredBox(
        color: mobile ? Tokens.rail : Tokens.background,
        child: Padding(
          padding: EdgeInsets.symmetric(
              horizontal: padding, vertical: mobile ? 2 : 7),
          child: _PageBody.constrained(_TerminalHeading(
            page: _page,
            mobile: mobile,
            trailing: _pageAccessory(mobile),
          )),
        ),
      ),
      const Divider(),
      Expanded(
        child: LayoutBuilder(
            builder: (_, space) => Column(children: [
                  if (_foregroundChecks.isNotEmpty ||
                      (_error != null && _localFailure == null))
                    ConstrainedBox(
                      constraints:
                          BoxConstraints(maxHeight: space.maxHeight * .42),
                      child: SingleChildScrollView(
                        primary: false,
                        padding: EdgeInsets.fromLTRB(padding, 8, padding, 0),
                        child: _PageBody.constrained(
                            Column(mainAxisSize: MainAxisSize.min, children: [
                          if (_foregroundChecks.isNotEmpty)
                            _CheckStrip(
                                request: _request,
                                kinds: Set.of(_foregroundChecks)),
                          if (_error != null && _localFailure == null)
                            _Notice(
                              kind: _NoticeKind.bad,
                              text: _error!,
                              action: TextButton(
                                onPressed: () => _refresh(() => _error = null),
                                child: const Text('关闭提示'),
                              ),
                            ),
                        ])),
                      ),
                    ),
                  Expanded(
                    child: _PageEntrance(
                      key: PageStorageKey(_page),
                      child: switch (_page) {
                        _AppPage.connect => _connectPage(),
                        _AppPage.traffic => _trafficPage(),
                        _AppPage.nodes => _nodesPage(),
                        _AppPage.region => _regionPage(),
                        _AppPage.checks => _checksPage(),
                        _AppPage.logs => LogsPage(
                            probes: _probes,
                            refreshTick: _logsRefreshTick,
                            fetchLogs: () =>
                                _request('GET', '/api/events?include=logs'),
                          ),
                        _AppPage.subscription => _subscriptionPage(),
                      },
                    ),
                  ),
                ])),
      ),
    ]);
  }
}
