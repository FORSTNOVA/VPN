import 'package:flutter/foundation.dart' show listEquals, mapEquals;
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import '../tokens.dart';
import 'terminal_icons.dart';
import 'probe_book.dart';
import 'hop_trace.dart';
import 'platform_check.dart';

class ChainEditor extends StatefulWidget {
  final List<String> available;
  final Map<String, String> nodeGroups;
  final Map<String, String> nodeLabels;
  final Map<String, String> nodeTransports;
  final List<String> initialHops;
  final String initialName;
  final Set<String> profileNames;
  final bool selectOnSave, liveChange;
  final Map<String, List<String>>? initialBackups;
  final Map<String, String> sessionTypes, initialSessions;
  final Set<String> wsEarlyDataNodes;
  final bool tunnelActive;
  final StageRequest? traceStage;
  final PlatformRequest? checkPlatforms;
  final ProbeBook book;
  final SpeedBook speeds;
  final Future<void> Function(String name, List<String> hops,
      Map<String, List<String>> backups, Map<String, String> sessions) save;

  const ChainEditor({
    super.key,
    required this.available,
    this.nodeGroups = const {},
    this.nodeTransports = const {},
    this.nodeLabels = const {},
    required this.initialHops,
    required this.initialName,
    this.profileNames = const {},
    this.selectOnSave = false,
    this.liveChange = false,
    this.initialBackups,
    this.sessionTypes = const {},
    this.initialSessions = const {},
    this.wsEarlyDataNodes = const {},
    this.tunnelActive = false,
    this.traceStage,
    this.checkPlatforms,
    required this.book,
    required this.speeds,
    required this.save,
  });

  @override
  State<ChainEditor> createState() => _ChainEditorState();
}

class _ChainEditorState extends State<ChainEditor> {
  late final TextEditingController _nameController;
  late final List<String> _hops;
  final _scroll = ScrollController();
  final _nameFocus = FocusNode(debugLabel: 'Chain name');

  late final Map<String, List<String>> _backups;
  Set<String> get _used => {..._hops, ..._backups.values.expand((v) => v)};
  ProbeBook get _pathBook => widget.book.forBackups(_backups);
  late final Map<String, String> _sessions;
  bool _isSaving = false;
  String? _globalError;

  @override
  void initState() {
    super.initState();
    _nameController = TextEditingController(text: widget.initialName);
    _sessions = Map.of(widget.initialSessions);
    _backups = {
      for (final e
          in (widget.initialBackups ?? <String, List<String>>{}).entries)
        e.key: List.of(e.value)
    };
    _hops = List<String>.from(widget.initialHops);
  }

  @override
  void dispose() {
    _scroll.dispose();
    _nameFocus.dispose();
    _nameController.dispose();
    super.dispose();
  }

  bool get _dirty {
    final initial = widget.initialBackups;
    return _nameController.text.trim() != widget.initialName ||
        !listEquals(_hops, widget.initialHops) ||
        !mapEquals(_sessions, widget.initialSessions) ||
        (initial != null &&
            (_backups.length != initial.length ||
                _backups.entries
                    .any((e) => !listEquals(e.value, initial[e.key]))));
  }

  Future<void> _leave() async {
    if (_dirty) {
      final discard = await showDialog<bool>(
        context: context,
        builder: (dialog) => AlertDialog(
          title: const Text('放弃未保存的改动？'),
          content: const Text('本次修改的名称、转发顺序和连接设置都将丢失。'),
          actions: [
            TextButton(
              onPressed: () => Navigator.pop(dialog, false),
              child: const Text('继续编辑'),
            ),
            FilledButton(
              style: FilledButton.styleFrom(
                  backgroundColor: Tokens.bad, foregroundColor: Colors.white),
              onPressed: () => Navigator.pop(dialog, true),
              child: const Text('放弃改动'),
            ),
          ],
        ),
      );
      if (!mounted || discard != true) return;
    }
    Navigator.of(context).pop(false);
  }

  void _edit(VoidCallback change) {
    setState(() {
      change();
      _globalError = null;
    });
  }

  void _move(int from, int to) {
    _edit(() => _hops.insert(to, _hops.removeAt(from)));
  }

  void _remove(int index) {
    _edit(() {
      final node = _hops.removeAt(index);
      _sessions.remove(node);
      final removed = _backups.remove(node);
      if (removed != null) {
        for (final backup in removed) {
          _sessions.remove(backup);
        }
      }
    });
  }

  Future<void> _replace(int index) async {
    final current = _hops[index];
    final used = _used;
    final candidates = widget.available
        .where((n) => n == current || !used.contains(n))
        .toList();

    final selected = await showModalBottomSheet<String>(
      context: context,
      isScrollControlled: true,
      useSafeArea: true,
      builder: (ctx) => _NodeSelectionSheet(
        book: _pathBook,
        prefix: _hops.take(index).toList(),
        title: '替换第 ${index + 1} 跳节点',
        current: current,
        nodes: candidates,
        nodeGroups: widget.nodeGroups,
        nodeLabels: widget.nodeLabels,
        nodeTransports: widget.nodeTransports,
      ),
    );

    if (selected != null && selected != current && mounted) {
      _edit(() {
        final backups = _backups.remove(current);
        if (backups != null) _backups[selected] = backups;
        _sessions.remove(current);
        _hops[index] = selected;
      });
    }
  }

  Future<void> _addNode() async {
    final used = _used;
    final candidates =
        widget.available.where((n) => !used.contains(n)).toList();

    final selected = await showModalBottomSheet<String>(
      context: context,
      isScrollControlled: true,
      useSafeArea: true,
      builder: (ctx) => _NodeSelectionSheet(
        book: _pathBook,
        prefix: List.of(_hops),
        title: '选择第 ${_hops.length + 1} 跳节点',
        nodes: candidates,
        nodeGroups: widget.nodeGroups,
        nodeLabels: widget.nodeLabels,
        nodeTransports: widget.nodeTransports,
      ),
    );

    if (selected != null && mounted) {
      _edit(() => _hops.add(selected));
    }
  }

  Future<void> _addBackup(int index) async {
    final primary = _hops[index];
    final used = _used;
    final selected = await showModalBottomSheet<String>(
      context: context,
      isScrollControlled: true,
      useSafeArea: true,
      builder: (_) => _NodeSelectionSheet(
          book: _pathBook,
          prefix: _hops.take(index).toList(),
          title: '选择第 ${index + 1} 跳的候选节点',
          nodes: widget.available.where((n) => !used.contains(n)).toList(),
          nodeGroups: widget.nodeGroups,
          nodeLabels: widget.nodeLabels,
          nodeTransports: widget.nodeTransports),
    );
    if (mounted && selected != null) {
      _edit(() => _backups.putIfAbsent(primary, () => []).add(selected));
    }
  }

  void _showError(String message) {
    setState(() {
      _isSaving = false;
      _globalError = message;
    });
    _scroll.jumpTo(0);
  }

  Future<void> _handleSave() async {
    final name = _nameController.text.trim();
    if (name.isEmpty) {
      _showError('请填写代理链名称');
      _nameFocus.requestFocus();
      return;
    }
    if (name != widget.initialName && widget.profileNames.contains(name)) {
      _showError('代理链名称已存在，请使用其他名称');
      _nameFocus.requestFocus();
      return;
    }
    if (_hops.length < 2 || _hops.length > 8) {
      _showError('请选择 2 至 8 跳，依次指定入口和出口。');
      return;
    }
    if (_hops.toSet().length != _hops.length) {
      _showError('节点链中不能包含重复节点');
      return;
    }

    if (widget.liveChange) {
      final confirmed = await showDialog<bool>(
        context: context,
        builder: (dialog) => AlertDialog(
          title: Text('立即应用「$name」？'),
          content: const Text('保存后将立即更新正在使用的线路，已有连接可能中断。'),
          actions: [
            TextButton(
                onPressed: () => Navigator.pop(dialog, false),
                child: const Text('继续编辑')),
            FilledButton(
                onPressed: () => Navigator.pop(dialog, true),
                child: const Text('保存并应用')),
          ],
        ),
      );
      if (!mounted || confirmed != true) return;
    }
    setState(() {
      _isSaving = true;
      _globalError = null;
    });

    try {
      await widget.save(
        name,
        List.unmodifiable(_hops),
        {for (final e in _backups.entries) e.key: List.unmodifiable(e.value)},
        _usedSessions,
      );
      if (mounted) Navigator.of(context).pop(true);
    } on Exception catch (error) {
      if (!mounted) rethrow;
      _showError('保存失败，${error.toString().replaceFirst('Exception: ', '')}');
    }
  }

  Map<String, String> get _usedSessions => {
        for (final node in _used)
          if (_sessions.containsKey(node)) node: _sessions[node]!,
      };

  @override
  Widget build(BuildContext context) {
    final used = _used;
    final hasCandidates = widget.available.any((node) => !used.contains(node));
    final canAdd = _hops.length < 8 && hasCandidates;
    final large = MediaQuery.textScalerOf(context).scale(14) > 18;
    final dirty = _dirty;
    final canSave = !_isSaving &&
        (dirty || widget.initialName.isEmpty || widget.selectOnSave);
    final actionLabel = widget.selectOnSave ? '保存并选用' : '保存';
    return PopScope<bool>(
      canPop: !_isSaving && !dirty,
      onPopInvokedWithResult: (didPop, _) {
        if (!didPop && !_isSaving) _leave();
      },
      child: CallbackShortcuts(
        bindings: {
          if (!_isSaving) ...{
            if (canSave)
              const SingleActivator(LogicalKeyboardKey.keyS,
                  control: true, includeRepeats: false): _handleSave,
            const SingleActivator(LogicalKeyboardKey.escape): _leave,
          },
        },
        child: Focus(
          autofocus: true,
          skipTraversal: true,
          child: Scaffold(
            appBar: AppBar(
              backgroundColor: Tokens.rail,
              foregroundColor: Tokens.ink,
              centerTitle: false,
              toolbarHeight: large ? 72 : 64,
              leading: IconButton(
                icon: const Icon(Icons.arrow_back),
                tooltip: '取消并返回',
                onPressed: _isSaving ? null : _leave,
              ),
              titleSpacing: 0,
              title: Text(
                  large
                      ? '代理链'
                      : widget.initialName.isEmpty
                          ? '新建代理链'
                          : '编辑代理链',
                  style: Tokens.pageTitle),
              actions: [
                Padding(
                  padding: const EdgeInsets.only(right: 12),
                  child: Tooltip(
                    message: '$actionLabel代理链  Ctrl+S',
                    child: FilledButton(
                      style: FilledButton.styleFrom(
                        minimumSize: const Size(82, 48),
                        padding: const EdgeInsets.symmetric(horizontal: 14),
                        shape: const BeveledRectangleBorder(
                            borderRadius: BorderRadius.only(
                                bottomRight: Radius.circular(10))),
                      ),
                      onPressed: canSave ? _handleSave : null,
                      child: Text(_isSaving ? '保存中' : actionLabel),
                    ),
                  ),
                ),
              ],
            ),
            body: SafeArea(
              child: ExcludeFocus(
                excluding: _isSaving,
                child: AbsorbPointer(
                  absorbing: _isSaving,
                  child: Align(
                    alignment: Alignment.topCenter,
                    child: ConstrainedBox(
                      constraints: const BoxConstraints(maxWidth: 860),
                      child: ReorderableListView(
                        scrollController: _scroll,
                        padding: const EdgeInsets.fromLTRB(14, 18, 14, 32),
                        buildDefaultDragHandles: false,
                        onReorderItem: _move,
                        header: _header(dirty),
                        footer: OutlinedButton.icon(
                          onPressed: canAdd ? _addNode : null,
                          icon: const Icon(Icons.add, size: 19),
                          label: Text(_hops.length >= 8
                              ? '已达到最大 8 跳限制'
                              : canAdd
                                  ? '追加下一跳节点'
                                  : '没有更多可用节点'),
                        ),
                        children: [
                          for (int i = 0; i < _hops.length; i++)
                            _hopCard(i, hasCandidates),
                        ],
                      ),
                    ),
                  ),
                ),
              ),
            ),
          ),
        ),
      ),
    );
  }

  Widget _header(bool dirty) => Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          if (_globalError case final error?)
            Semantics(
              liveRegion: true,
              child: Container(
                margin: const EdgeInsets.only(bottom: 14),
                padding: const EdgeInsets.all(12),
                color: Tokens.badTint,
                child: Text(error,
                    style: Tokens.body.copyWith(color: Tokens.errorInk)),
              ),
            ),
          if (widget.tunnelActive)
            const Padding(
              padding: EdgeInsets.only(bottom: 12),
              child: Text('当前 TUN 可能接管到第一跳的连接。要测本机直达入口的延迟，请先断开 TUN。',
                  style: Tokens.small),
            ),
          TextField(
            controller: _nameController,
            focusNode: _nameFocus,
            onChanged: (_) => setState(() => _globalError = null),
            decoration: InputDecoration(
              labelText: '代理链名称',
              hintText: '输入名称',
              prefixIcon: const Icon(TerminalIcons.chain, size: 20),
              suffixIcon: _nameController.text.isEmpty
                  ? null
                  : IconButton(
                      tooltip: '清除名称',
                      icon: const Icon(Icons.clear, size: 18),
                      onPressed: () => _edit(_nameController.clear),
                    ),
            ),
          ),
          const SizedBox(height: 16),
          Wrap(
              spacing: 12,
              runSpacing: 4,
              crossAxisAlignment: WrapCrossAlignment.center,
              children: [
                Semantics(
                    header: true,
                    child: Text('转发顺序 (${_hops.length}/8)',
                        style: Tokens.section)),
                Text(_hops.length < 2 ? '至少需要 2 跳' : '从入口到出口',
                    style: Tokens.small),
                if (dirty)
                  Text('未保存',
                      style: Tokens.small.copyWith(color: Tokens.yellow)),
              ]),
          if (_hops.length >= 2)
            Wrap(
                spacing: 8,
                crossAxisAlignment: WrapCrossAlignment.center,
                children: [
                  if (widget.traceStage case final trace?)
                    TextButton.icon(
                      icon: const Icon(Icons.timeline, size: 18),
                      label: const Text('逐跳连接检测'),
                      onPressed: () => showDialog<void>(
                        context: context,
                        builder: (_) => HopTrace(
                          hops: List.of(_hops),
                          backups: {
                            for (final e in _backups.entries)
                              e.key: List.of(e.value)
                          },
                          sessions: _usedSessions,
                          request: trace,
                        ),
                      ),
                    ),
                  if (widget.checkPlatforms case final check?)
                    PlatformCheckButton(
                      hops: _hops,
                      backups: _backups,
                      sessions: _usedSessions,
                      request: check,
                    ),
                ]),
          const SizedBox(height: 12),
        ],
      );

  Widget _hopCard(int index, bool hasCandidates) {
    final node = _hops[index];
    final last = index == _hops.length - 1;
    final color = index == 0
        ? Tokens.cyan
        : last
            ? Tokens.yellow
            : Tokens.inkMuted;
    final role = index == 0
        ? '入口'
        : last
            ? '出口'
            : '中继';
    return Padding(
      key: ValueKey(node),
      padding: const EdgeInsets.only(bottom: 12),
      child: Material(
        color: Tokens.surface,
        child: Container(
          decoration: BoxDecoration(
              border: Border(left: BorderSide(width: 3, color: color))),
          padding: const EdgeInsets.fromLTRB(12, 8, 10, 4),
          child:
              Column(crossAxisAlignment: CrossAxisAlignment.stretch, children: [
            Row(children: [
              Text((index + 1).toString().padLeft(2, '0'),
                  style: Tokens.terminal.copyWith(color: color, fontSize: 22)),
              const SizedBox(width: 10),
              Expanded(
                  child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Text(
                      [role, if (widget.nodeTransports[node] case final t?) t]
                          .join(' · '),
                      style: Tokens.hint
                          .copyWith(color: color, fontWeight: FontWeight.w700)),
                  Text(widget.nodeLabels[node] ?? node, style: Tokens.section),
                ],
              )),
              if (_hops.length > 1)
                Tooltip(
                    message: '拖动调整顺序',
                    child: ReorderableDragStartListener(
                      index: index,
                      child: const MouseRegion(
                          cursor: SystemMouseCursors.grab,
                          child: SizedBox.square(
                              dimension: 48,
                              child: Icon(Icons.drag_indicator))),
                    )),
            ]),
            ..._sessionOption(node),
            Wrap(children: [
              PathProbeButton(book: widget.book, hops: [node], title: '测单节点'),
              if (index > 0)
                PathProbeButton(
                  book: _pathBook,
                  hops: _hops.sublist(0, index + 1),
                  title: last ? '测整链' : '测前置路径',
                ),
              if (last)
                PathSpeedButton(
                    book: widget.speeds, hops: _hops, backups: _backups),
            ]),
            if (widget.initialBackups != null) ...[
              for (final backup in _backups[node] ?? const <String>[]) ...[
                ListTile(
                  contentPadding: EdgeInsets.zero,
                  leading: const Icon(Icons.alt_route),
                  title: Text('候选 · ${widget.nodeLabels[backup] ?? backup}',
                      style: Tokens.body),
                  trailing: IconButton(
                    tooltip: '移除候选节点',
                    icon: const Icon(Icons.close),
                    onPressed: () => _edit(() {
                      final members = _backups[node]!;
                      members.remove(backup);
                      if (members.isEmpty) _backups.remove(node);
                      _sessions.remove(backup);
                    }),
                  ),
                ),
                ..._sessionOption(backup),
              ],
              Align(
                  alignment: Alignment.centerLeft,
                  child: TextButton.icon(
                      icon: const Icon(Icons.add, size: 17),
                      label: const Text('添加候选节点（自动选优）'),
                      onPressed:
                          hasCandidates ? () => _addBackup(index) : null)),
            ],
            const Divider(),
            Wrap(alignment: WrapAlignment.end, children: [
              _action(Icons.arrow_upward, '上移',
                  index > 0 ? () => _move(index, index - 1) : null),
              _action(Icons.arrow_downward, '下移',
                  last ? null : () => _move(index, index + 1)),
              _action(Icons.swap_horiz, '替换', () => _replace(index)),
              _action(Icons.delete_outline, '移除', () => _remove(index),
                  color: Tokens.errorInk),
            ]),
          ]),
        ),
      ),
    );
  }

  List<Widget> _sessionOption(String node) {
    final type = widget.sessionTypes[node];
    if (widget.wsEarlyDataNodes.contains(node)) {
      return [
        DropdownButtonFormField<String>(
          key: ValueKey(node),
          initialValue: _sessions[node] ?? 'normal',
          isExpanded: true,
          decoration: const InputDecoration(labelText: '连接方式'),
          items: const [
            DropdownMenuItem(value: 'normal', child: Text('普通连接')),
            DropdownMenuItem(value: 'mux', child: Text('TCP 多路复用')),
            DropdownMenuItem(
                value: 'ws-early-data', child: Text('WebSocket 首包合并')),
          ],
          onChanged: (mode) => _edit(() {
            if (mode == 'normal') {
              _sessions.remove(node);
            } else {
              _sessions[node] = mode!;
            }
          }),
        ),
        if (_sessions[node] == 'mux')
          const Text('服务端需启用 sing-mux（Yamux）', style: Tokens.hint),
        if (_sessions[node] == 'ws-early-data')
          const Text('需服务端支持 Sec-WebSocket-Protocol 早期数据', style: Tokens.hint),
      ];
    }
    final mux = const {'vmess', 'vless', 'ss', 'trojan'}.contains(type);
    final quic = const {'hysteria2', 'hy2', 'tuic'}.contains(type);
    if (!mux && !quic) return [];
    final mode = mux ? 'mux' : 'keepalive';
    return [
      SwitchListTile(
        contentPadding: EdgeInsets.zero,
        title: Text(mux ? 'TCP 多路复用' : 'QUIC 长连接保活', style: Tokens.body),
        subtitle: Text(mux ? '服务端需启用 sing-mux（Yamux）' : '启用后心跳间隔最长 5 秒',
            style: Tokens.hint),
        value: _sessions[node] == mode,
        onChanged: (on) => _edit(() {
          if (on) {
            _sessions[node] = mode;
          } else {
            _sessions.remove(node);
          }
        }),
      ),
    ];
  }

  Widget _action(IconData icon, String tooltip, VoidCallback? action,
          {Color? color}) =>
      IconButton(
        visualDensity: VisualDensity.standard,
        constraints: const BoxConstraints(minWidth: 48, minHeight: 48),
        icon: Icon(icon, size: 20),
        color: color,
        tooltip: tooltip,
        onPressed: action,
      );
}

class _NodeSelectionSheet extends StatefulWidget {
  final String title;
  final String? current;
  final List<String> nodes;
  final Map<String, String> nodeGroups;
  final Map<String, String> nodeLabels;
  final Map<String, String> nodeTransports;
  final ProbeBook book;
  final List<String> prefix;

  const _NodeSelectionSheet({
    required this.title,
    this.current,
    required this.nodes,
    required this.nodeGroups,
    this.nodeTransports = const {},
    this.nodeLabels = const {},
    required this.book,
    required this.prefix,
  });

  @override
  State<_NodeSelectionSheet> createState() => _NodeSelectionSheetState();
}

class _NodeSelectionSheetState extends State<_NodeSelectionSheet> {
  final _search = TextEditingController();
  final _collapsed = <String>{};
  String? _selectedGroup;

  String _groupOf(String node) {
    final mapped = widget.nodeGroups[node]?.trim();
    if (mapped != null && mapped.isNotEmpty) return mapped;
    final name = node.trim();
    final end = name.indexOf(']');
    return name.startsWith('[') && end > 1 ? name.substring(0, end + 1) : '默认源';
  }

  @override
  void dispose() {
    _search.dispose();
    super.dispose();
  }

  Widget _chip(String? group, int count) => Padding(
        padding: const EdgeInsets.only(right: 6),
        child: ChoiceChip(
          label: Text('${group ?? '全部'} ($count)'),
          selected: _selectedGroup == group,
          onSelected: (_) => setState(() => _selectedGroup = group),
        ),
      );

  Widget _nodeTile(String node) {
    final current = node == widget.current;
    final transport = widget.nodeTransports[node] ?? '';
    final label = widget.nodeLabels[node] ?? node;
    return ListTile(
      dense: true,
      title: Text(transport.isEmpty ? label : '$label [$transport]',
          style: TextStyle(
            fontWeight: current ? FontWeight.bold : FontWeight.normal,
            color: current ? Theme.of(context).colorScheme.primary : null,
          )),
      subtitle: Wrap(children: [
        PathProbeButton(book: widget.book, hops: [node], title: '测单节点'),
        if (widget.prefix.isNotEmpty)
          PathProbeButton(
              book: widget.book, hops: [...widget.prefix, node], title: '测此路径'),
      ]),
      onTap: () => Navigator.of(context).pop(node),
    );
  }

  @override
  Widget build(BuildContext context) {
    final query = _search.text.trim().toLowerCase();
    final matches = <String, List<String>>{};
    var total = 0;
    for (final node in widget.nodes) {
      final group = _groupOf(node);
      final bucket = matches.putIfAbsent(group, () => []);
      if (group.toLowerCase().contains(query) ||
          (widget.nodeLabels[node] ?? node).toLowerCase().contains(query)) {
        bucket.add(node);
        total++;
      }
    }
    final groups = [
      ...matches.keys.where((g) => g != '默认源' && g != '手动节点'),
      if (matches.containsKey('默认源')) '默认源',
      if (matches.containsKey('手动节点')) '手动节点',
    ];
    final visible = groups.where((g) =>
        (_selectedGroup == null || g == _selectedGroup) &&
        matches[g]!.isNotEmpty);
    return Padding(
      padding: EdgeInsets.only(bottom: MediaQuery.viewInsetsOf(context).bottom),
      child: DraggableScrollableSheet(
        initialChildSize: 0.75,
        minChildSize: 0.35,
        maxChildSize: 0.95,
        expand: false,
        builder: (context, controller) => CustomScrollView(
          controller: controller,
          slivers: [
            SliverToBoxAdapter(
                child: Padding(
              padding: const EdgeInsets.fromLTRB(16, 8, 16, 4),
              child: Column(children: [
                Row(children: [
                  Expanded(
                      child: Text(widget.title,
                          style: Theme.of(context).textTheme.titleMedium)),
                  TextButton(
                      onPressed: () => Navigator.of(context).pop(),
                      child: const Text('取消')),
                ]),
                TextField(
                  controller: _search,
                  onChanged: (_) => setState(() {}),
                  decoration: InputDecoration(
                    isDense: true,
                    hintText: '搜索节点名或订阅分组',
                    prefixIcon: const Icon(Icons.search),
                    suffixIcon: _search.text.isEmpty
                        ? null
                        : IconButton(
                            tooltip: '清除搜索',
                            icon: const Icon(Icons.clear),
                            onPressed: () => setState(_search.clear),
                          ),
                  ),
                ),
                if (groups.length > 1)
                  SingleChildScrollView(
                    scrollDirection: Axis.horizontal,
                    child: Row(children: [
                      _chip(null, total),
                      for (final group in groups)
                        _chip(group, matches[group]!.length),
                    ]),
                  ),
              ]),
            )),
            if (visible.isEmpty)
              SliverFillRemaining(
                  hasScrollBody: false,
                  child: Center(
                    child: Column(mainAxisSize: MainAxisSize.min, children: [
                      const Text('未找到匹配的节点'),
                      TextButton(
                          onPressed: () => setState(() {
                                _search.clear();
                                _selectedGroup = null;
                              }),
                          child: const Text('清除筛选')),
                    ]),
                  )),
            for (final group in visible) ...[
              SliverToBoxAdapter(
                  child: ListTile(
                dense: true,
                title: Text(group),
                trailing: Row(mainAxisSize: MainAxisSize.min, children: [
                  Text('${matches[group]!.length}'),
                  Icon(query.isEmpty && _collapsed.contains(group)
                      ? Icons.expand_more
                      : Icons.expand_less),
                ]),
                enabled: query.isEmpty,
                onTap: () => setState(() {
                  if (!_collapsed.remove(group)) _collapsed.add(group);
                }),
              )),
              if (query.isNotEmpty || !_collapsed.contains(group))
                SliverList.builder(
                    itemCount: matches[group]!.length,
                    itemBuilder: (_, index) =>
                        _nodeTile(matches[group]![index])),
            ],
          ],
        ),
      ),
    );
  }
}
