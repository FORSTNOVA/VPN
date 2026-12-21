import 'dart:io';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import '../cfnext.dart';
import '../cfnext_web.dart';
import '../cfnext_pages.dart';
import 'share_dialog.dart';

class CdnDownloadCount extends StatelessWidget {
  const CdnDownloadCount(
      {super.key, required this.value, required this.onChanged});
  final int value;
  final ValueChanged<int>? onChanged;

  @override
  Widget build(BuildContext context) => DropdownButton<int>(
        value: value,
        items: [
          for (final count in [1, 3, 5, 10, 20, 0])
            DropdownMenuItem(
                value: count,
                child: Text(count == 0 ? '下载测速：全部' : '下载测速：前 $count 个')),
        ],
        onChanged: onChanged == null ? null : (n) => onChanged!(n!),
      );
}

String cdnSource(Json row) => switch (row['domainOnly']) {
      true => ' · 订阅域名新增',
      false => ' · 与订阅域名重合',
      _ => '',
    };

Iterable<Widget> cdnLatencyOnly(Json report) sync* {
  for (final row in (report['latencyOnly'] as List).cast<Json>()) {
    yield ListTile(
        dense: true,
        title: Text(row['ip'] as String),
        subtitle: Text("${row['ms']} ms · 未选入下载测速${cdnSource(row)}"));
  }
}

Iterable<Widget> cdnDnsErrors(Json report) sync* {
  final errors = report['dnsErrors'] as Map;
  if (errors.isNotEmpty) {
    yield ExpansionTile(
      title: Text("DNS 解析失败（${errors.length}）"),
      children: [
        for (final failure in errors.entries)
          ListTile(
              title: Text(failure.key as String),
              subtitle: Text(failure.value as String)),
      ],
    );
  }
}

String cdnFailure(Json row) => row['ms'] == null
    ? row['error'] as String
    : "${row['ms']} ms · ${row['error']}";

class PanelWorkspace {
  PanelWorkspace(this.registry, this.optimize,
      {this.cloudRequest = cfRequest, this.panelRequest = cfDirectRequest,
      this.ingressProbe});
  final CfRequest cloudRequest, panelRequest;
  final Future<Json> Function(Json? change) registry;
  final Future<Json> Function(
          String uri, bool ipv6, List<String> addresses, int downloadLimit)
      optimize;
  final Future<Json> Function(String ip, int port)? ingressProbe;
  List<String> addresses = [];
  final sessions = <Uri, CfPanel>{};
  Uri? active;
  List<Json> pending = [];
  String? pendingHost;
  PanelWeb? _web;
  Future<void> closeWeb() async {
    final web = _web;
    _web = null;
    if (web != null) await web.close();
  }

  Future<Uri> webUrl(CfPanel panel) async {
    if (_web?.panel != panel) {
      await closeWeb();
      _web = await PanelWeb.start(panel, ingressProbe: ingressProbe);
    }
    return _web!.url;
  }

  Future<void> sync([Json? change]) async {
    final reply = await registry(change);
    addresses = (reply['panels'] as List).cast<String>();
  }
}

enum _Page { manage, login, deploy, standalone, local, pages }

class CfNextDialog extends StatefulWidget {
  const CfNextDialog({super.key, required this.workspace});
  final PanelWorkspace workspace;
  @override
  State<CfNextDialog> createState() => _CfNextDialogState();
}

class _CfNextDialogState extends State<CfNextDialog> {
  final address = TextEditingController(), password = TextEditingController();
  final ingress = TextEditingController(), testNode = TextEditingController();
  final account = TextEditingController(), token = TextEditingController();
  final prefix = TextEditingController(text: 'cfnext'),
      entry = TextEditingController(text: 'admin');
  late var draft = WorkerDeployment(send: workspace.cloudRequest);
  late var pagesDraft = PanelPages(send: workspace.cloudRequest);
  late var standalone = PanelPages(send: workspace.cloudRequest);
  late _Page page;
  String status = '';
  String? error;
  bool busy = false;
  List<String> entries = [];
  String version = '';
  Map<String, Uri> subscriptions = {};
  String format = '';
  bool worker = false, ipv6 = false;
  String subscriptionMode = '';
  Json? measurement;
  int downloadLimit = 3;
  final selected = <String>{};
  PanelWorkspace get workspace => widget.workspace;
  CfPanel get panel => workspace.sessions[workspace.active]!;
  @override
  void initState() {
    super.initState();
    page = workspace.active == null ? _Page.login : _Page.manage;
    run(() async {
      await workspace.sync();
      if (page == _Page.manage) await load();
    });
  }

  @override
  void dispose() {
    for (final c in [
      address,
      password,
      ingress,
      testNode,
      account,
      token,
      prefix,
      entry
    ]) {
      c.dispose();
    }
    super.dispose();
  }

  Future<void> run(Future<void> Function() action) async {
    setState(() {
      busy = true;
      status = '';
      error = null;
    });
    try {
      await action();
    } catch (e) {
      if (mounted) {
        setState(() {
          status = '';
          error = e.toString();
        });
      }
    } finally {
      if (mounted) setState(() => busy = false);
    }
  }

  Future<void> load() async {
    final cfg = await panel.read();
    final rows = (cfg['preferredIPs'] as List).cast<Json>();
    final links = {
      for (final f in ['', 'clash', 'singbox']) f: panel.subscription(cfg, f)
    };
    if (mounted) {
      setState(() {
        entries = [for (final r in rows) '${r['ip']}  ·  ${r['port'] ?? 443}'];
        version = cfg['version'].toString();
        subscriptions = links;
        worker = cfg['mode'] == '' || cfg['mode'] == 'worker';
        final optimizer = cfg['optimizer'] as Json?;
        subscriptionMode = switch (optimizer?['subMode']) {
          'custom' when optimizer?['subIncludeDefault'] == true =>
            '自定义入口 + 默认节点',
          'custom' => '仅自定义入口',
          'random' => '随机池',
          _ => '默认节点池',
        };
      });
    }
  }

  Future<void> login({Uri? freshPages}) async {
    final p = freshPages == null
        ? await CfPanel.login(address.text, password.text,
            send: ingress.text.trim().isEmpty
                ? workspace.panelRequest
                : panelTransport(ingress.text))
        : await connectPagesPanel(
            freshPages, password.text, workspace.panelRequest);
    await workspace.closeWeb();
    await workspace.sync({'action': 'add', 'address': p.loginUrl.toString()});
    workspace.sessions[p.loginUrl] = p;
    workspace.active = p.loginUrl;
    if (!mounted) return;
    setState(() {
      page = _Page.manage;
      password.clear();
      resetPanel();
    });
    await load();
  }

  Future<void> deploy() async {
    void progress(String s) {
      if (mounted) setState(() => status = s);
    }

    final isPages = page == _Page.standalone;
    final asset = await rootBundle.load(PanelPages.asset);
    final compressed =
        asset.buffer.asUint8List(asset.offsetInBytes, asset.lengthInBytes);
    final Uri url;
    if (isPages) {
      url = await standalone.deployStandalone(
          account.text.trim(),
          token.text.trim(),
          entry.text.trim(),
          password.text,
          compressed,
          progress);
    } else {
      url = await draft.create(
          account.text.trim(),
          token.text.trim(),
          prefix.text.trim(),
          entry.text.trim(),
          password.text,
          compressed,
          progress);
    }
    if (!mounted) return;
    setState(() {
      token.clear();
      if (isPages) {
        standalone = PanelPages(send: workspace.cloudRequest);
      } else {
        draft = WorkerDeployment(send: workspace.cloudRequest);
      }
      ingress.clear();
      address.text = url.toString();
      page = _Page.login;
      status = '已部署，正在连接 ${url.host}';
    });
    await workspace.sync({'action': 'add', 'address': url.toString()});
    try {
      await login(freshPages: isPages ? url : null);
    } on HandshakeException {
      if (isPages || !url.host.endsWith('.workers.dev')) rethrow;
      throw const HttpException(
          'Worker 已部署，面板地址已保存。当前网络与 workers.dev 的 TLS 握手失败，可用「添加 Pages 入口」连接。');
    }
  }

  Future<void> publishPages() async {
    final url = await pagesDraft
        .create(address.text, account.text.trim(), token.text.trim(), (value) {
      if (mounted) setState(() => status = value);
    });
    await workspace.sync({'action': 'add', 'address': url.toString()});
    if (!mounted) return;
    setState(() {
      address.text = url.toString();
      ingress.clear();
      pagesDraft = PanelPages(send: workspace.cloudRequest);
      token.clear();
      password.clear();
      page = _Page.login;
      status = 'Pages 入口已部署，使用原面板密码登录即可。';
    });
  }

  Widget field(TextEditingController c, String label,
          {bool secret = false,
          bool locked = false,
          ValueChanged<String>? onChanged}) =>
      Padding(
          padding: const EdgeInsets.only(bottom: 8),
          child: TextField(
              controller: c,
              enabled: !busy && !locked,
              obscureText: secret,
              enableSuggestions: !secret,
              autocorrect: false,
              onChanged: onChanged,
              decoration: InputDecoration(labelText: label)));
  void showPage(_Page next) => setState(() {
        page = next;
        status = '';
        error = null;
        password.clear();
        token.clear();
        measurement = null;
        selected.clear();
      });
  void resetPanel() {
    entries = [];
    version = '';
    subscriptionMode = '';
    subscriptions = {};
    measurement = null;
    selected.clear();
  }

  Future<void> measure() async {
    setState(() {
      measurement = null;
      selected.clear();
      status = '正在通过此 Worker 测量入口延迟和下载速度…';
    });
    final (uri, addresses) = page == _Page.local
        ? (testNode.text.trim(), <String>[])
        : await panel.probeSource();
    final result =
        await workspace.optimize(uri, ipv6, addresses, downloadLimit);
    if (mounted) {
      setState(() {
        measurement = result;
        if (page == _Page.local) {
          final first = (result['rows'] as List)
              .cast<Json>()
              .where((row) => row['ip'] is String)
              .firstOrNull;
          if (first != null) selected.add(first['ip'] as String);
        }
        status = '';
      });
    }
  }

  Future<void> sendSelected(Json result) async {
    final rows = [
      for (final ip in selected)
        {'ip': ip, 'port': result['port'], 'name': 'CFNext'},
    ];
    if (page == _Page.local) {
      final uri = Uri.parse(testNode.text.trim());
      final host = (uri.queryParameters['sni'] ??
              uri.queryParameters['host'] ??
              uri.host)
          .toLowerCase();
      if (workspace.pending.isNotEmpty && workspace.pendingHost != host) {
        throw StateError('已有另一批入口待上报，请先上报或清除该批结果');
      }
      workspace.pendingHost = host;
      workspace.pending = [...workspace.pending, ...rows];
      final target = workspace.sessions.keys
          .where((url) => url.host == host.toLowerCase())
          .firstOrNull;
      if (target != null) {
        workspace.active = target;
        showPage(_Page.manage);
        await load();
      } else {
        showPage(_Page.login);
        final saved = workspace.addresses
            .where((url) => Uri.parse(url).host == host.toLowerCase())
            .firstOrNull;
        if (saved != null) address.text = saved;
        if (mounted) {
          setState(() => status = '待上报 ${rows.length} 个入口，请连接 $host 的面板');
        }
      }
      return;
    }
    final count = await panel.append(rows);
    if (mounted) {
      setState(() {
        selected.clear();
        status = '自定义订阅已生效，新增 $count 个入口';
      });
    }
    await load();
  }

  Widget optimizer() =>
      Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
        const Text('CDN 入口优选'),
        Wrap(
            spacing: 8,
            crossAxisAlignment: WrapCrossAlignment.center,
            children: [
              DropdownButton<bool>(
                value: ipv6,
                items: const [
                  DropdownMenuItem(value: false, child: Text('IPv4')),
                  DropdownMenuItem(value: true, child: Text('IPv6')),
                ],
                onChanged: busy
                    ? null
                    : (v) => setState(() {
                          ipv6 = v!;
                          selected.clear();
                          measurement = null;
                        }),
              ),
              CdnDownloadCount(
                  value: downloadLimit,
                  onChanged: busy
                      ? null
                      : (value) => setState(() {
                            downloadLimit = value;
                            measurement = null;
                            selected.clear();
                          })),
              FilledButton.icon(
                  onPressed: busy ? null : () => run(measure),
                  icon: const Icon(Icons.speed),
                  label: const Text('开始入口优选')),
            ]),
        if (measurement case final result?) ...[
          Text(cdnCandidateCounts(result)),
          if (page == _Page.manage &&
              panel.loginUrl.host.endsWith('.workers.dev') &&
              result['candidateConnected'] == 0 &&
              (result['errors'] as List)
                  .cast<Json>()
                  .any((row) => row['ip'] == null))
            const Text(
                '原入口和候选都未连通。若 Workers 域名直连握手失败，请用可直连的 Pages 面板复制新订阅后重测。'),
          FilledButton.tonal(
              onPressed: busy || selected.isEmpty
                  ? null
                  : () => run(() => sendSelected(result)),
              child: Text(page == _Page.local
                  ? '送到面板上报（${selected.length}）'
                  : '加入自定义订阅（${selected.length}）')),
          for (final row in (result['rows'] as List).cast<Json>())
            if (row['ip'] == null)
              Text(
                  "订阅原入口 · ${row['ms']} ms · ${(row['mbps'] as num).toStringAsFixed(2)} Mbps")
            else
              CheckboxListTile(
                  contentPadding: EdgeInsets.zero,
                  dense: true,
                  title: Text(row['ip'] as String),
                  subtitle: Text(
                      "${row['ms']} ms · ${(row['mbps'] as num).toStringAsFixed(2)} Mbps${cdnSource(row)}"),
                  value: selected.contains(row['ip']),
                  onChanged: busy
                      ? null
                      : (checked) => setState(() {
                            if (checked!) {
                              selected.add(row['ip'] as String);
                            } else {
                              selected.remove(row['ip']);
                            }
                          })),
          ...cdnLatencyOnly(result),
          ...cdnDnsErrors(result),
          if ((result['errors'] as List).isNotEmpty)
            ExpansionTile(
                title: Text("测速失败（${result['errors'].length}）"),
                children: [
                  for (final e in result['errors'] as List)
                    ListTile(
                        title: Text("${e['ip'] ?? '订阅原入口'}"),
                        subtitle: Text(cdnFailure(e as Json) + cdnSource(e))),
                ]),
        ],
      ]);
  Widget management() =>
      Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
        DropdownButton<Uri>(
            isExpanded: true,
            value: workspace.active,
            items: [
              for (final u in workspace.sessions.keys)
                DropdownMenuItem(
                    value: u,
                    child: Text('${u.host}${u.path}',
                        overflow: TextOverflow.ellipsis)),
            ],
            onChanged: busy
                ? null
                : (u) => run(() async {
                      setState(() {
                        workspace.active = u;
                        resetPanel();
                      });
                      await load();
                    })),
        Wrap(children: [
          FilledButton.tonalIcon(
              icon: const Icon(Icons.open_in_new),
              label: const Text('打开完整面板'),
              onPressed: busy
                  ? null
                  : () => run(() async {
                        final channel = MethodChannel(Platform.isWindows
                            ? 'smartvpn/lifecycle'
                            : 'smartvpn/host');
                        await channel.invokeMethod<void>('openCfPanel',
                            (await workspace.webUrl(panel)).toString());
                      })),
          TextButton(
              onPressed: busy ? null : () => run(load),
              child: const Text('刷新面板')),
          TextButton(
              onPressed: busy
                  ? null
                  : () => run(() async {
                        await Clipboard.setData(
                            ClipboardData(text: panel.loginUrl.toString()));
                        if (mounted) setState(() => status = '已复制面板地址');
                      }),
              child: const Text('复制面板地址')),
          TextButton(
              onPressed: busy
                  ? null
                  : () => run(() async {
                        await workspace.closeWeb();
                        workspace.sessions.remove(workspace.active);
                        workspace.active = workspace.sessions.keys.firstOrNull;
                        setState(() {
                          resetPanel();
                          page = workspace.active == null
                              ? _Page.login
                              : _Page.manage;
                        });
                        if (workspace.active != null) await load();
                      }),
              child: const Text('移除本机会话')),
        ]),
        if (version.isNotEmpty) Text('CFNext $version'),
        if (subscriptions.isNotEmpty) ...[
          const Divider(),
          const Text('订阅链接'),
          Text('订阅模式 · $subscriptionMode'),
          if (worker && entries.isNotEmpty && subscriptionMode != '仅自定义入口')
            TextButton(
                onPressed: busy
                    ? null
                    : () => run(() async {
                          final cfg = await panel.read();
                          await panel.append(
                              (cfg['preferredIPs'] as List).cast<Json>());
                          await load();
                          if (mounted) setState(() => status = '订阅已切换为仅自定义入口');
                        }),
                child: const Text('仅使用已保存入口')),
          Wrap(
              spacing: 10,
              crossAxisAlignment: WrapCrossAlignment.center,
              children: [
                DropdownButton<String>(
                    value: format,
                    items: const [
                      DropdownMenuItem(value: '', child: Text('自动识别')),
                      DropdownMenuItem(value: 'clash', child: Text('Clash')),
                      DropdownMenuItem(
                          value: 'singbox', child: Text('sing-box')),
                    ],
                    onChanged:
                        busy ? null : (v) => setState(() => format = v!)),
                TextButton.icon(
                    icon: const Icon(Icons.copy),
                    label: const Text('复制订阅链接'),
                    onPressed: busy
                        ? null
                        : () => run(() async {
                              await Clipboard.setData(ClipboardData(
                                  text: subscriptions[format]!.toString()));
                              if (mounted) setState(() => status = '已复制订阅链接');
                            })),
                TextButton.icon(
                    icon: const Icon(Icons.qr_code),
                    label: const Text('二维码分享'),
                    onPressed: busy ? null : () => showDialog<void>(
                        context: context,
                        builder: (_) => ShareDialog(
                          title: '分享 CFNext 订阅',
                          formats: const {'': '自动识别', 'clash': 'Clash', 'singbox': 'sing-box'},
                          initialFormat: format,
                          payload: (choice) => subscriptions[choice]!.toString(),
                        ))),
              ]),
          SelectableText(subscriptions[format]!.toString()),
          const Divider(),
          if (worker)
            optimizer()
          else
            const Text('要使用 CDN 入口优选，请在完整面板中切换到 Worker 模式。'),
        ],
        ExpansionTile(title: Text('已保存的优选入口（${entries.length}）'), children: [
          if (entries.isEmpty && subscriptions.isNotEmpty)
            const ListTile(title: Text('面板尚未保存优选入口')),
          for (final e in entries)
            ListTile(dense: true, title: SelectableText(e)),
        ]),
        if (workspace.pending.isNotEmpty) ...[
          const SizedBox(height: 8),
          const Text('待上报入口'),
          for (final r in workspace.pending)
            SelectableText("${r['ip']} · ${r['port']} · ${r['name']}"),
          const Text('上报后订阅仅使用自定义入口，已有自定义地址会保留。'),
          if (workspace.pendingHost != null &&
              workspace.pendingHost != panel.loginUrl.host)
            Text('这批入口是在 ${workspace.pendingHost} 上测得，请连接对应面板。'),
          FilledButton(
              onPressed: busy ||
                      workspace.pendingHost != null &&
                          workspace.pendingHost != panel.loginUrl.host
                  ? null
                  : () => run(() async {
                        final count = await panel.append(workspace.pending);
                        workspace.pending = [];
                        workspace.pendingHost = null;
                        if (mounted) {
                          setState(() => status = '面板已确认，新增 $count 个入口');
                        }
                        await load();
                      }),
              child: const Text('追加到此面板')),
          TextButton(
              onPressed: busy
                  ? null
                  : () => setState(() {
                        workspace.pending = [];
                        workspace.pendingHost = null;
                      }),
              child: const Text('清除待上报结果')),
        ],
      ]);

  @override
  Widget build(BuildContext context) => PopScope(
      canPop: !busy,
      child: AlertDialog(
        title: const Text('CFNext 面板'),
        content: SizedBox(
            width: 490,
            child: SingleChildScrollView(
                child: Column(
                    mainAxisSize: MainAxisSize.min,
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                  Wrap(spacing: 6, children: [
                    if (workspace.active != null)
                      ChoiceChip(
                          label: const Text('管理与上报'),
                          selected: page == _Page.manage,
                          onSelected: busy
                              ? null
                              : (_) {
                                  showPage(_Page.manage);
                                  run(load);
                                }),
                    ChoiceChip(
                        label: const Text('连接面板'),
                        selected: page == _Page.login,
                        onSelected: busy ? null : (_) => showPage(_Page.login)),
                    ChoiceChip(
                        label: const Text('一键部署 Pages'),
                        selected: page == _Page.standalone,
                        onSelected:
                            busy ? null : (_) => showPage(_Page.standalone)),
                    ChoiceChip(
                        label: const Text('添加 Pages 入口'),
                        selected: page == _Page.pages,
                        onSelected: busy
                            ? null
                            : (_) {
                                if (!pagesDraft.started &&
                                    workspace.active != null) {
                                  address.text = workspace.active.toString();
                                }
                                showPage(_Page.pages);
                              }),
                    ChoiceChip(
                        label: const Text('本地 IP 优选'),
                        selected: page == _Page.local,
                        onSelected: busy ? null : (_) => showPage(_Page.local)),
                    ChoiceChip(
                        label: const Text('部署 Worker'),
                        selected: page == _Page.deploy,
                        onSelected:
                            busy ? null : (_) => showPage(_Page.deploy)),
                  ]),
                  const SizedBox(height: 10),
                  if (page == _Page.manage) management(),
                  if (page == _Page.pages) ...[
                    const Text(
                        '为同账户的 Worker 新建公开的 pages.dev 入口，沿用原面板密码、节点和 KV。令牌需有 Pages 编辑及 Worker 读取权限。'),
                    field(address, '原 Worker 面板登录地址（含路径）',
                        locked: pagesDraft.started),
                    field(account, 'Cloudflare 账户 ID',
                        locked: pagesDraft.started),
                    field(token, 'Cloudflare API 令牌', secret: true),
                  ],
                  if (page == _Page.local) ...[
                    const Text('粘贴此 Worker 的 VLESS 或 Trojan 节点链接，直接从本机测速。'),
                    field(testNode, 'WebSocket + TLS 节点链接',
                        secret: true,
                        onChanged: (_) => setState(() {
                              measurement = null;
                              selected.clear();
                            })),
                    optimizer(),
                  ],
                  if (page == _Page.login) ...[
                    for (final saved in workspace.addresses)
                      ListTile(
                          contentPadding: EdgeInsets.zero,
                          title: Text(saved),
                          onTap: busy
                              ? null
                              : () => setState(() {
                                    address.text = saved;
                                    password.clear();
                                  }),
                          trailing: IconButton(
                              tooltip: '移除已保存地址',
                              icon: const Icon(Icons.delete_outline),
                              onPressed: busy
                                  ? null
                                  : () => run(() async {
                                        await workspace.sync({
                                          'action': 'remove',
                                          'address': saved
                                        });
                                        final uri = Uri.parse(saved);
                                        if (workspace._web?.panel.loginUrl ==
                                            uri) {
                                          await workspace.closeWeb();
                                        }
                                        workspace.sessions.remove(uri);
                                        if (workspace.active == uri) {
                                          workspace.active = workspace
                                              .sessions.keys.firstOrNull;
                                          resetPanel();
                                        }
                                        if (address.text == saved) {
                                          address.clear();
                                          password.clear();
                                        }
                                      }))),
                    field(address, '面板登录地址（含路径）'),
                    field(ingress, '指定直连 IP（可选，保留面板域名验证证书）'),
                    field(password, '面板密码', secret: true),
                    if (workspace.pending.isNotEmpty)
                      Text('登录后可上报 ${workspace.pending.length} 个已选入口。'),
                  ],
                  if (page == _Page.deploy || page == _Page.standalone) ...[
                    Text(page == _Page.standalone
                        ? '新建独立的 pages.dev 面板和专用 KV。令牌需要 Cloudflare Pages 编辑和 Workers KV Storage 编辑权限。'
                        : '在你的 Cloudflare 账户新建单文件 Worker 和专用 KV。令牌需要编辑 Workers Scripts 和 Workers KV Storage 权限。'),
                    field(account, 'Cloudflare 账户 ID',
                        locked: page == _Page.standalone
                            ? standalone.started
                            : draft.started),
                    field(token, 'Cloudflare API 令牌', secret: true),
                    if (page == _Page.deploy)
                      field(prefix, 'Worker 名称前缀（自动添加唯一后缀）',
                          locked: draft.started),
                    field(entry, '面板登录路径',
                        locked: page == _Page.standalone
                            ? standalone.started
                            : draft.started),
                    field(password, '新面板密码（至少 8 位）', secret: true),
                  ],
                  if (busy) const LinearProgressIndicator(),
                  if (status.isNotEmpty) SelectableText(status),
                  if (error != null)
                    SelectableText(error!,
                        style: TextStyle(
                            color: Theme.of(context).colorScheme.error)),
                ]))),
        actions: [
          TextButton(
              onPressed: busy ? null : () => Navigator.pop(context),
              child: const Text('关闭')),
          if (page == _Page.login)
            FilledButton(
                onPressed: busy ? null : () => run(login),
                child: const Text('登录')),
          if (page == _Page.deploy || page == _Page.standalone)
            FilledButton(
                onPressed: busy ? null : () => run(deploy),
                child: Text(page == _Page.standalone ? '部署并打开面板' : '部署并连接')),
          if (page == _Page.pages)
            FilledButton(
                onPressed: busy ? null : () => run(publishPages),
                child: const Text('创建 Pages 入口')),
        ],
      ));
}
