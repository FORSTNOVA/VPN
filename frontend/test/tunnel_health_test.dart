import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:smartvpn_windows/main.dart' show TunnelHealthCard;

const _counts = {
  'isolatedFlows': 2,
  'refusedConnections': 32,
  'localRefusedConnections': 27,
  'remoteRefusedConnections': 4,
  'proxyRefusedConnections': 1,
  'proxyConnectFailures': 3,
};

void main() {
  testWidgets(
      'narrow diagnostic panel distinguishes tunnel, local and remote failures',
      (tester) async {
    await tester.binding.setSurfaceSize(const Size(335, 800));
    addTearDown(() => tester.binding.setSurfaceSize(null));
    await tester.pumpWidget(MaterialApp(
      home: Scaffold(
          body: SingleChildScrollView(
              child: TunnelHealthCard(report: {
        ..._counts,
        'events': [
          for (final code in [
            'local_refused',
            'proxy_refused',
            'proxy_connect_failed',
            'remote_refused',
            'socks_udp_closed',
            'owner_denied',
            'owner_conflict',
            'owner_exited',
            'owner_lookup_failed',
            'service_failed',
            'tunnel_io',
            'retrying',
            'recovered'
          ])
            <String, dynamic>{
              'code': code,
              'at': 1797000000000,
              'version': '0.5.4-dev.55',
              'attempt': code == 'retrying' ? 2 : 0,
              'os': code.endsWith('_refused') ? 10061 : null,
              'detail': 'private endpoint'
            },
        ],
        'firstFault': const <String, dynamic>{
          'code': 'flow_panic',
          'at': 1796000000000
        },
      }))),
    ));
    expect(find.text('本机未监听 27 次'), findsOneWidget);
    expect(find.text('节点连接失败 3 次'), findsOneWidget);
    expect(find.text('隔离异常 2 次'), findsOneWidget);
    expect(find.text('其他拒绝 4 次'), findsOneWidget);
    await tester.tap(find.text('连接诊断记录'));
    await tester.pumpAndSettle();
    for (final text in [
      '本次连接累计拒绝 32 次，其中本机 27 次、代理节点 1 次、其他 4 次。',
      '节点连接失败 3 次，包含 1 次拒绝和 2 次其他建连错误。',
      '本机端口未监听不影响代理链评分。',
      '本机端口未监听',
      '代理节点拒绝连接',
      '代理节点连接失败',
      '远端拒绝连接',
      'SOCKS5 控制连接已关闭，已释放对应 UDP 会话',
      'Windows 拒绝访问应用信息，无法判断连接归属',
      '多个进程匹配同一套接字，已停止该连接',
      '查询期间进程已退出或变化，已停止该连接',
      'Windows 查询连接归属失败',
      '本地服务异常退出',
      '隧道读写中断',
      '正在恢复隧道',
      '隧道已恢复收发',
      '已隔离异常连接'
    ]) {
      expect(find.text(text), findsOneWidget);
    }
    expect(find.textContaining('系统错误 10061'), findsNWidgets(3));
    expect(find.textContaining('private endpoint'), findsNothing);
    expect(tester.takeException(), isNull);
  });

  testWidgets(
      'missing counters are reported without fabricating an attribution',
      (tester) async {
    await tester.pumpWidget(const MaterialApp(
      home: Scaffold(
        body: TunnelHealthCard(report: {
          'refusedConnections': 21,
          'events': [
            {'code': 'remote_refused', 'os': 10061}
          ],
        }),
      ),
    ));
    expect(find.text('服务未提供完整的分类计数'), findsOneWidget);
    expect(find.textContaining('节点连接失败'), findsNothing);
    await tester.tap(find.text('连接诊断记录'));
    await tester.pumpAndSettle();
    expect(find.text('本次连接累计拒绝 21 次。'), findsOneWidget);
    expect(find.text('远端拒绝连接'), findsOneWidget);
    expect(tester.takeException(), isNull);
  });

  testWidgets(
      'reports recovery or terminal failure without a false connected state',
      (tester) async {
    for (final flag in ['recovering', 'failed']) {
      await tester.pumpWidget(MaterialApp(
          home: Scaffold(body: TunnelHealthCard(report: {flag: true}))));
      expect(find.text(flag == 'recovering' ? '正在恢复隧道' : '隧道已停止，请重新连接'),
          findsOneWidget);
      expect(tester.takeException(), isNull);
    }
  });
}
