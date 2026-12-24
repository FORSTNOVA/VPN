part of '../main.dart';

extension _ChainProfiles on _HomePageState {
  // This host commits a saved profile to its active router. The Windows
  // runtime stores a new profile separately until the user selects it.
  bool get _androidChainHost =>
      _androidOverview && _rustKernel == 'smartvpn-engine';
  bool get _routeRunning => _connected || _kernelRunning;
  bool get _switchLocked =>
      _routeRunning && !_windowsOverview && !_androidChainHost;

  Future<bool> _confirmChainSwitch(BuildContext page, String? name) async {
    final answer = await showDialog<bool>(
      context: page,
      builder: (dialog) => AlertDialog(
        title: Text(name == null ? '停用当前代理链？' : '切换到「$name」？'),
        content: const Text('新请求将立即改用新的线路，已有连接可能中断。已保存的代理链会保留。'),
        actions: [
          TextButton(
              onPressed: () => Navigator.pop(dialog, false),
              child: const Text('保持当前线路')),
          FilledButton(
              onPressed: () => Navigator.pop(dialog, true),
              child: const Text('确认切换')),
        ],
      ),
    );
    return answer == true;
  }

  Future<void> _editChain() async {
    var changing = false;
    String? operationError;
    await Navigator.of(context).push<void>(MaterialPageRoute(
      builder: (_) => StatefulBuilder(builder: (page, update) {
        Future<void> change(Future<void> Function() action) async {
          update(() {
            changing = true;
            operationError = null;
          });
          try {
            await action();
          } on Exception catch (error) {
            if (!page.mounted) rethrow;
            operationError = error.toString().replaceFirst('Exception: ', '');
          } finally {
            if (page.mounted) update(() => changing = false);
          }
        }

        Future<void> edit(String? original) async {
          final saved = await Navigator.of(page).push<bool>(
              MaterialPageRoute(builder: (_) => _profileEditor(original)));
          if (saved == true && page.mounted) {
            await change(_loadState);
          }
        }

        Future<void> select(String? name) async {
          if (_routeRunning && !await _confirmChainSwitch(page, name)) return;
          if (!page.mounted) return;
          await change(() async {
            await _request('PUT', '/api/nodes/chain', body: {
              'name': name ?? '',
              'enabled': name != null,
              'hops': name == null ? <String>[] : _chains[name]!,
            });
            await _loadState();
          });
        }

        Future<void> remove(String name) async {
          final confirmed = await showDialog<bool>(
            context: page,
            builder: (dialog) => AlertDialog(
              title: Text('删除代理链「$name」？'),
              content: const Text('将从本地配置移除这条链和各跳设置，节点仍会保留。'),
              actions: [
                TextButton(
                    onPressed: () => Navigator.pop(dialog, false),
                    child: const Text('取消')),
                FilledButton(
                  style: FilledButton.styleFrom(
                      backgroundColor: Tokens.bad,
                      foregroundColor: Colors.white),
                  onPressed: () => Navigator.pop(dialog, true),
                  child: const Text('删除'),
                ),
              ],
            ),
          );
          if (!page.mounted || confirmed != true) return;
          await change(() async {
            await _request('DELETE',
                '/api/nodes/chain/profile?name=${Uri.encodeQueryComponent(name)}');
            await _loadState();
          });
        }

        final locked = _switchLocked;
        final profiles = [
          if (_chainEnabled && _chains.containsKey(_chainName)) _chainName,
          for (final name in _chains.keys)
            if (!_chainEnabled || name != _chainName) name,
        ];
        return Scaffold(
          appBar: AppBar(title: const Text('代理链')),
          body: SafeArea(
            child: Align(
              alignment: Alignment.topCenter,
              child: ConstrainedBox(
                constraints: const BoxConstraints(maxWidth: 860),
                child: ListView(
                  padding: const EdgeInsets.fromLTRB(16, 18, 16, 32),
                  children: [
                    Wrap(
                        spacing: 12,
                        runSpacing: 6,
                        crossAxisAlignment: WrapCrossAlignment.center,
                        children: [
                          FilledButton.icon(
                            onPressed: changing ? null : () => edit(null),
                            icon: const Icon(Icons.add, size: 20),
                            label: const Text('新建代理链'),
                          ),
                          if (_chainEnabled)
                            TextButton(
                              onPressed: changing || locked
                                  ? null
                                  : () => select(null),
                              child: const Text('停用代理链'),
                            ),
                        ]),
                    if (_routeRunning)
                      Padding(
                        padding: const EdgeInsets.only(top: 12),
                        child: Text(
                            locked
                                ? '断开连接后可切换代理链。'
                                : _androidChainHost
                                    ? '保存并选用或切换代理链后，新请求将立即使用新线路。'
                                    : '切换主线路将立即生效。修改应用分组正在使用的链路会触发重连。',
                            style: Tokens.small),
                      ),
                    if (operationError case final message?)
                      Padding(
                        padding: const EdgeInsets.only(top: 12),
                        child: _Notice(text: message, kind: _NoticeKind.bad),
                      ),
                    if (changing)
                      const Padding(
                        padding: EdgeInsets.only(top: 12),
                        child: Text('正在更新代理链…', style: Tokens.small),
                      ),
                    if (profiles.isEmpty)
                      const _EmptyState(
                          text: '还没有保存的代理链。新建时依次选择入口、中继和出口，至少需要两个节点。'),
                    for (final name in profiles)
                      _profileCard(
                        name,
                        edit: changing ? null : () => edit(name),
                        select: changing || locked ? null : () => select(name),
                        remove: changing ||
                                (_routeRunning &&
                                    (!_androidChainHost ||
                                        (_chainEnabled && name == _chainName)))
                            ? null
                            : () => remove(name),
                      ),
                  ],
                ),
              ),
            ),
          ),
        );
      }),
    ));
  }

  Widget _profileCard(
    String name, {
    required VoidCallback? edit,
    required VoidCallback? select,
    required VoidCallback? remove,
  }) {
    final selected = _chainEnabled && name == _chainName;
    final hops = _chains[name]!;
    final backups = _chainBackups?[name] ?? const <String, List<String>>{};
    return Padding(
      padding: const EdgeInsets.only(top: 16),
      child: _Panel(
        highlighted: selected,
        child:
            Column(crossAxisAlignment: CrossAxisAlignment.stretch, children: [
          Row(children: [
            Icon(TerminalIcons.chain,
                color: selected ? Tokens.yellow : Tokens.cyan),
            const SizedBox(width: 10),
            Expanded(child: Text(name, style: Tokens.section)),
            if (selected)
              const _Badge(
                  label: '已选用', color: Tokens.yellow, tint: Tokens.yellowTint),
            if (remove != null)
              IconButton(
                tooltip: '删除代理链「$name」',
                onPressed: remove,
                color: Tokens.errorInk,
                icon: const Icon(Icons.delete_outline, size: 20),
              ),
          ]),
          const SizedBox(height: 14),
          Wrap(
            spacing: 8,
            runSpacing: 8,
            crossAxisAlignment: WrapCrossAlignment.center,
            children: [
              for (final (i, node) in hops.indexed) ...[
                if (i > 0) const Icon(Icons.chevron_right, size: 16),
                DecoratedBox(
                  decoration:
                      const BoxDecoration(color: Tokens.surfaceElevated),
                  child: Padding(
                    padding:
                        const EdgeInsets.symmetric(horizontal: 10, vertical: 8),
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        Text(
                            i == 0
                                ? '入口'
                                : i == hops.length - 1
                                    ? '出口'
                                    : '中继 $i',
                            style: Tokens.hint),
                        Text(_displayLabels[node] ?? node,
                            style: Tokens.body.copyWith(
                                color: Tokens.ink,
                                fontWeight: FontWeight.w700)),
                        if (backups[node] case final nodes?)
                          Text(
                              '候选 · ${nodes.map((n) => _displayLabels[n] ?? n).join('、')}',
                              style: Tokens.hint),
                        if (_chainSessions?[name]?[node] == 'keepalive')
                          Text('QUIC 保活已开启',
                              style: Tokens.small.copyWith(color: Tokens.cyan)),
                      ],
                    ),
                  ),
                ),
              ],
            ],
          ),
          const SizedBox(height: 12),
          const Divider(),
          const SizedBox(height: 8),
          Wrap(
              spacing: 4,
              crossAxisAlignment: WrapCrossAlignment.center,
              children: [
                OutlinedButton(onPressed: edit, child: const Text('查看 / 编辑')),
                if (!selected)
                  TextButton(onPressed: select, child: const Text('选用')),
                PathProbeButton(
                  book: _probes.forBackups(backups),
                  hops: hops,
                  title: '测整链',
                ),
                PathSpeedButton(book: _speeds, hops: hops, backups: backups),
              ]),
        ]),
      ),
    );
  }

  ChainEditor _profileEditor(String? original) => ChainEditor(
        checkPlatforms: _checkPlatforms,
        nodeLabels: _displayLabels,
        traceStage: (body) =>
            _request('POST', '/api/nodes/chain/stage', body: body),
        available: _nodes.map((n) => n.name).toSet().toList(),
        nodeGroups: {
          for (final n in _nodes) n.name: nodeSourceKind(n),
        },
        nodeTransports: {
          for (final n in _nodes) n.name: nodeTransportProtocol(n),
        },
        initialHops: original == null ? const [] : _chains[original]!,
        tunnelActive: _windowsOverview &&
            _kernelRunning &&
            _connectionMode != 'system-proxy',
        sessionTypes: _chainSessions != null
            ? {for (final n in _nodes) n.name: n.type.toLowerCase()}
            : const {},
        wsEarlyDataNodes: {
          if (_wsEarlyDataSupported)
            for (final n in _nodes)
              if (n.type.toLowerCase() == 'vless' &&
                  n.network.toLowerCase() == 'ws' &&
                  n.tls)
                n.name,
        },
        initialSessions: _chainSessions?[original] ?? const {},
        initialBackups:
            _chainBackups == null ? null : _chainBackups![original] ?? {},
        initialName: original ?? '',
        profileNames: _chains.keys.toSet(),
        selectOnSave:
            _androidChainHost && (!_chainEnabled || original != _chainName),
        liveChange: _routeRunning &&
            (_androidChainHost ||
                (original != null && _chainEnabled && original == _chainName)),
        book: _probes,
        speeds: _speeds,
        save: (name, hops, backups, sessions) async {
          await _request('PUT', '/api/nodes/chain/profile', body: {
            'original': original ?? '',
            'name': name,
            if (_chainBackups != null) 'backups': backups,
            if (_chainSessions != null) 'sessions': sessions,
            'hops': hops
          });
        },
      );
}
