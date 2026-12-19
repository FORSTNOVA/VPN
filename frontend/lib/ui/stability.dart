part of '../main.dart';

extension _StabilityTools on _HomePageState {
  Widget _stabilityEntry() => _Panel(
          child: ListTile(
        contentPadding: EdgeInsets.zero,
        leading:
            const Icon(Icons.swap_vert_circle_outlined, color: Tokens.cyan),
        title: const Text('大文件传输稳定性'),
        subtitle:
            Text(_connected ? '上传、下载与双向并发 · 核实实际传输路径' : '连接后可比较系统隧道和本地代理'),
        trailing: const Icon(Icons.chevron_right),
        onTap: !_connected
            ? null
            : () => showDialog<void>(
                context: context,
                barrierDismissible: false,
                builder: (_) => _StabilityDialog(
                    systemAvailable: _tunActive,
                    port: _mixedPort,
                    observe: () => _request('GET', '/api/diagnostics/transfer'),
                    previous: _lastTransfer,
                    save: (test) => _lastTransfer = test)),
      ));
}

class _StabilityDialog extends StatefulWidget {
  const _StabilityDialog(
      {required this.systemAvailable,
      required this.port,
      required this.observe,
      required this.save,
      required this.previous});
  final bool systemAvailable;
  final int port;
  final Future<Map<String, dynamic>> Function() observe;
  final ValueChanged<StabilityRun> save;
  final StabilityRun? previous;
  @override
  State<_StabilityDialog> createState() => _StabilityDialogState();
}

class _StabilityDialogState extends State<_StabilityDialog> {
  late bool system = widget.systemAvailable;
  bool multi = false, retry = false;
  String direction = 'up';
  int size = 10, custom = 0;
  int get mb => size == 0 ? custom : size;
  bool get browser => system && Platform.isAndroid;
  late StabilityRun? test = widget.previous;
  bool get busy => test?.running == true;
  @override
  void dispose() {
    test?.cancel();
    super.dispose();
  }

  Future<void> begin() async {
    if (busy || mb <= 0 || mb > 1024 || !system && widget.port <= 0) return;
    final next = StabilityRun(
        direction: direction,
        bytes: mb * 1000000,
        port: system ? 0 : widget.port,
        segmented: multi,
        retry: retry,
        observe: widget.observe,
        update: () {
          if (mounted) setState(() {});
        },
        openBrowser: browser
            ? (url) async {
                await const MethodChannel('smartvpn/host')
                    .invokeMethod<bool>('stabilityBrowser', url);
              }
            : null);
    setState(() => test = next);
    await next.start();
    if (mounted) widget.save(next);
  }

  Widget runReport(StabilityRun r) {
    String speed(int n) => r.elapsed < 1
        ? '—'
        : '${(n * 8 / r.elapsed / 1000).toStringAsFixed(2)} Mbps';
    String mb(int n) => (n / 1000000).toStringAsFixed(2);
    final path = r.system ? '系统 TUN' : '本地代理';
    return Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
      const Divider(height: 24),
      Text('$path · ${r.phase}',
          style: TextStyle(
              color: r.finished
                  ? (r.clean ? Tokens.ok : Tokens.warn)
                  : Tokens.cyan,
              fontWeight: FontWeight.bold)),
      const SizedBox(height: 6),
      LinearProgressIndicator(value: r.progress),
      Text(
          '${(r.elapsed / 1000).toStringAsFixed(1)} 秒 · ${(r.progress * 100).toStringAsFixed(1)}%'),
      if (r.uploading)
        Text(
            '上传 ${mb(r.up)} MB · 已确认 ${mb(r.confirmedUp)} MB · ${speed(r.confirmedUp)}'),
      if (r.downloading)
        Text(
            '下载 ${mb(r.down)} MB · 已确认 ${mb(r.confirmedDown)} MB · ${speed(r.confirmedDown)}'),
      Text('传输异常 ${r.errors} · 重试 ${r.retries} · 中断 ${r.interruptions}'),
      Text(
          '延迟探测 ${r.latency.length} 次成功 / ${r.probeErrors} 次失败${r.latency.isEmpty ? "" : " · 最新 ${r.latency.last} ms · P95 ${r.p95} ms"}'),
      Text('$path 观测  ↑ ${mb(r.observedUp)} MB　↓ ${mb(r.observedDown)} MB',
          style: Tokens.hint),
      if (r.finished && !r.cancelled && !r.verified)
        Text(
            r.direct
                ? '检测到测速域名命中直连规则，本次不算代理通过。'
                : '隧道观测量未达到计划载荷的 90%，不能确认经过所选路径。',
            style: Tokens.small),
    ]);
  }

  @override
  Widget build(BuildContext context) {
    final valid = mb >= 1 && mb <= 1024 && (system || widget.port > 0);
    final times = direction == 'both' ? 2 : 1;
    final maxMb = valid
        ? (mb + (retry ? (multi || browser ? math.min(mb, 5) : mb) : 0)) * times
        : 0;
    return PopScope(
        canPop: !busy,
        child: AlertDialog(
          title: const Text('大文件传输稳定性'),
          scrollable: true,
          content: SizedBox(
              width: 540,
              child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  mainAxisSize: MainAxisSize.min,
                  children: [
                    if (!busy) ...[
                      Wrap(spacing: 8, children: [
                        ChoiceChip(
                            label: const Text('系统 TUN'),
                            selected: system,
                            onSelected: widget.systemAvailable
                                ? (_) => setState(() => system = true)
                                : null),
                        ChoiceChip(
                            label: const Text('本地代理'),
                            selected: !system,
                            onSelected: widget.port > 0
                                ? (_) => setState(() => system = false)
                                : null),
                      ]),
                      Text(
                          browser
                              ? '通过外部浏览器传输，打开后请保持测试页在前台。浏览器可能存在单独的分流规则。'
                              : system
                                  ? '使用系统路由发起传输，核对隧道是否承载本次测试。'
                                  : '显式连接本机代理端口，测试代理链本身。',
                          style: Tokens.small),
                      const SizedBox(height: 8),
                      Wrap(spacing: 8, children: [
                        for (final entry in const {
                          'up': '上传',
                          'down': '下载',
                          'both': '双向并发'
                        }.entries)
                          ChoiceChip(
                              label: Text(entry.value),
                              selected: direction == entry.key,
                              onSelected: (_) =>
                                  setState(() => direction = entry.key)),
                      ]),
                      const Text('每方向测试量', style: Tokens.hint),
                      Wrap(spacing: 8, children: [
                        for (final n in [10, 50, 100, 0])
                          ChoiceChip(
                              label: Text(n == 0 ? '自定义' : '$n MB'),
                              selected: size == n,
                              onSelected: (_) => setState(() => size = n))
                      ]),
                      if (size == 0)
                        TextFormField(
                            initialValue: custom == 0 ? '' : '$custom',
                            keyboardType: TextInputType.number,
                            inputFormatters: [
                              FilteringTextInputFormatter.digitsOnly,
                              LengthLimitingTextInputFormatter(4)
                            ],
                            decoration: InputDecoration(
                                labelText: '1 到 1024 MB',
                                errorText: valid ? null : '请输入有效大小'),
                            onChanged: (v) =>
                                setState(() => custom = int.tryParse(v) ?? 0)),
                      SwitchListTile.adaptive(
                          contentPadding: EdgeInsets.zero,
                          dense: true,
                          value: multi || browser,
                          title: const Text('持续分段传输'),
                          subtitle: Text(browser
                              ? '浏览器每次最多 5 MB'
                              : '开启后每次最多 5 MB，关闭时每方向一个大请求。'),
                          onChanged: browser
                              ? null
                              : (v) => setState(() => multi = v)),
                      SwitchListTile.adaptive(
                          contentPadding: EdgeInsets.zero,
                          dense: true,
                          value: retry,
                          title: const Text('失败后每方向最多重试一次'),
                          onChanged: (v) => setState(() => retry = v)),
                      if (valid)
                        Text(
                            '预计载荷 ${mb * times} MB${retry ? "，含重试最多 $maxMb MB" : ""}，另有少量探测及协议流量。向 Cloudflare Speed Test 发送生成的数据，不读取个人文件。',
                            style: Tokens.hint),
                    ],
                    if (test != null) runReport(test!),
                  ])),
          actions: [
            if (busy)
              FilledButton(
                  onPressed: () => test?.cancel(), child: const Text('取消测试'))
            else ...[
              TextButton(
                  onPressed: () => Navigator.pop(context),
                  child: const Text('关闭')),
              FilledButton(
                  onPressed: valid ? begin : null, child: const Text('开始传输')),
            ],
          ],
        ));
  }
}
