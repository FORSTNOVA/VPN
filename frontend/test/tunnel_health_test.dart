import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:smartvpn_windows/main.dart' show TunnelHealthCard;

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
        'isolatedFlows': 2,
        'refusedConnections': 4,
        'events': [
          for (final code in [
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
              'os': code == 'remote_refused' ? 10061 : null,
              'detail': 'private endpoint'
            },
        ],
        'firstFault': const <String, dynamic>{
          'code': 'flow_panic',
          'at': 1796000000000
        },
      }))),
    ));
    expect(find.text('隔离异常 2 次 · 远端拒绝 4 次'), findsOneWidget);
    await tester.tap(find.text('连接诊断记录'));
    await tester.pumpAndSettle();
    for (final text in [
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
    expect(find.textContaining('系统错误 10061'), findsOneWidget);
    expect(find.textContaining('private endpoint'), findsNothing);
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
