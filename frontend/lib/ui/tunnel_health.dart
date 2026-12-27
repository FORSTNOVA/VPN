part of '../main.dart';

/// Show only the typed fields produced by the local tunnel journal.
String _incidentLabel(String code) => switch (code) {
      'route_failure' => '线路巡检未通过',
      'exit_changed' => '双源确认出口变化',
      'service_started' => '本地服务已启动',
      'service_failed' => '本地服务异常退出',
      'tunnel_started' => '代理内核已启动',
      'flow_panic' => '已隔离异常连接',
      'flow_cancelled' => '已清理取消的连接',
      'local_refused' => '本机端口未监听',
      'proxy_refused' => '代理节点拒绝连接',
      'proxy_connect_failed' => '代理节点连接失败',
      'remote_refused' => '远端拒绝连接',
      'socks_udp_closed' => 'SOCKS5 控制连接已关闭，已释放对应 UDP 会话',
      'owner_denied' => 'Windows 拒绝访问应用信息，无法判断连接归属',
      'owner_conflict' => '多个进程匹配同一套接字，已停止该连接',
      'owner_exited' => '查询期间进程已退出或变化，已停止该连接',
      'owner_lookup_failed' => 'Windows 查询连接归属失败',
      'listener_error' => '代理监听异常，正在重试',
      'controller_error' => '本地控制请求未完成',
      'maintenance_error' => '后台检查失败，本地服务继续运行',
      'tunnel_io' => '隧道读写中断',
      'tunnel_panic' => '隧道处理任务异常',
      'retrying' => '正在恢复隧道',
      'recovered' => '隧道已恢复收发',
      'exhausted' => '隧道恢复失败',
      'stopped' => '已断开',
      _ => '连接状态变化',
    };

/// This journal contains no request destinations, node links or credentials.
class TunnelHealthCard extends StatelessWidget {
  const TunnelHealthCard({super.key, required this.report});
  final Map<String, dynamic> report;

  static String _meta(Map<String, dynamic> event) {
    final at = event['at'];
    final stamp = at is int && at >= 0 && at <= 253402300799999
        ? DateTime.fromMillisecondsSinceEpoch(at).toString().substring(5, 19)
        : '';
    final attempt = event['attempt'];
    final os = event['os'];
    return [
      if (stamp.isNotEmpty) stamp,
      if (attempt is int && attempt > 0) '第 $attempt 次',
      if (os is int) '系统错误 $os',
      if (event['version'] is String && (event['version'] as String).isNotEmpty)
        event['version'] as String,
    ].join(' · ');
  }

  @override
  Widget build(BuildContext context) {
    final events = (report['events'] as List? ?? const [])
        .whereType<Map<String, dynamic>>()
        .toList();
    final first = report['firstFault'];
    if (first is Map<String, dynamic> &&
        !events
            .any((e) => e['at'] == first['at'] && e['code'] == first['code'])) {
      events.add(first);
    }
    final Widget summary;
    final details = <Widget>[];
    if (report
        case {
          'isolatedFlows': int isolated,
          'refusedConnections': int refused,
          'localRefusedConnections': int local,
          'remoteRefusedConnections': int remote,
          'proxyRefusedConnections': int proxyRefused,
          'proxyConnectFailures': int proxyFailures,
        }) {
      summary = Wrap(spacing: 12, children: [
        Text('本机未监听 $local 次'),
        Text('节点连接失败 $proxyFailures 次'),
        if (remote > 0) Text('其他拒绝 $remote 次'),
        if (isolated > 0) Text('隔离异常 $isolated 次'),
      ]);
      details.addAll([
        Text(
            '本次连接累计拒绝 $refused 次，其中本机 $local 次、代理节点 $proxyRefused 次、其他 $remote 次。'),
        if (proxyFailures > proxyRefused)
          Text(
              '节点连接失败 $proxyFailures 次，包含 $proxyRefused 次拒绝和 ${proxyFailures - proxyRefused} 次其他建连错误。'),
        if (local > 0) const Text('本机端口未监听不影响代理链评分。', style: Tokens.hint),
        const Divider(height: 20),
      ]);
    } else {
      summary =
          const Text('服务未提供完整的分类计数', style: TextStyle(color: Tokens.warn));
      if (report['refusedConnections'] case int refused) {
        details.add(Text('本次连接累计拒绝 $refused 次。'));
      }
    }
    return _Panel(
      child: Theme(
        data: Theme.of(context).copyWith(dividerColor: Colors.transparent),
        child: ExpansionTile(
          key: const PageStorageKey('tunnel'),
          tilePadding: EdgeInsets.zero,
          childrenPadding: const EdgeInsets.only(bottom: 8),
          leading: const Icon(Icons.monitor_heart_outlined, color: Tokens.cyan),
          title: const Text('连接诊断记录'),
          subtitle: report['recovering'] == true
              ? const Text('正在恢复隧道')
              : report['failed'] == true
                  ? const Text('隧道已停止，请重新连接')
                  : summary,
          expandedCrossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            ...details,
            if (report['writeFailed'] == true)
              const Text('记录写入失败，目前仅可查看内存中的事件。',
                  style: TextStyle(color: Tokens.warn)),
            if (events.isEmpty) const Text('暂无连接记录', style: Tokens.hint),
            for (final e in events)
              Padding(
                padding: const EdgeInsets.symmetric(vertical: 7),
                child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Text(_incidentLabel(e['code'] as String? ?? ''),
                          style: TextStyle(
                            color: switch (e['code']) {
                              'service_failed' ||
                              'exhausted' ||
                              'tunnel_panic' ||
                              'tunnel_io' =>
                                Tokens.errorInk,
                              'proxy_refused' ||
                              'proxy_connect_failed' ||
                              'owner_denied' ||
                              'owner_conflict' ||
                              'owner_exited' ||
                              'owner_lookup_failed' ||
                              'socks_udp_closed' =>
                                Tokens.warn,
                              'recovered' || 'tunnel_started' => Tokens.ok,
                              _ => null,
                            },
                          )),
                      const SizedBox(height: 3),
                      Text(_meta(e), style: Tokens.hint),
                    ]),
              ),
          ],
        ),
      ),
    );
  }
}
