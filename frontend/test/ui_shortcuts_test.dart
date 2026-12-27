import 'dart:async';
import 'dart:io';
import 'dart:ui' show SemanticsAction;

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:smartvpn_windows/main.dart';
import 'package:smartvpn_windows/tokens.dart';
import 'package:smartvpn_windows/ui/terminal_icons.dart';

class _Service {
  _Service(this.state, this.nodes);

  final List<Map<String, dynamic>> nodes;
  final tray = <Map<Object?, Object?>>[];
  final connect = Completer<Map<String, dynamic>>();
  final disconnect = Completer<Map<String, dynamic>>();

  final Map<String, dynamic> state;
  final trafficRequests = <String>[];
  final selection = <String>[];
  final profileWrites = <Map<String, dynamic>>[];
  int routeChecks = 0;
  Completer<Map<String, dynamic>>? pendingRouteCheck;
  List<Map<String, dynamic>> connections = const [];
  Completer<void>? pendingTraffic;
  final patches = <Map<String, dynamic>>[];
  final probe = Completer<Map<String, dynamic>>();
  late Map<String, dynamic> Function(Map<String, dynamic>) warp;

  Future<Map<String, dynamic>> request(String method, String route,
      {Map<String, dynamic>? body}) async {
    if (method == 'GET' &&
        (route == '/api/traffic' || route == '/api/traffic?view=summary')) {
      trafficRequests.add(route);
      await pendingTraffic?.future;
      return {
        'available': true,
        'uploadTotal': 10,
        'downloadTotal': 20,
        'uploadRate': 1,
        'downloadRate': 2,
        'connectionCount': connections.length,
        if (route == '/api/traffic') ...{
          'shownCount': connections.length,
          'connections': connections,
        },
      };
    }
    if (method == 'POST' && route == '/api/tun/check') {
      routeChecks++;
      if (pendingRouteCheck case final pending?) return pending.future;
      return {
        'active': true,
        'checks': [
          {'name': '代理路径', 'state': 'fail', 'detail': '未收到响应'}
        ]
      };
    }
    if (method == 'PUT' && route == '/api/nodes/chain/profile') {
      profileWrites.add(body!);
      return {'ok': true};
    }
    if (method == 'PUT' && route == '/api/nodes/chain') {
      state['chain'] = body!;
      profileWrites.add(body);
      return {'ok': true};
    }
    if (method == 'PUT' && route == '/api/nodes/select') {
      final name = body!['name'] as String;
      selection.add(name);
      state['selectedNode'] = name;
      state['chain'] = {'enabled': false};
      return {'ok': true};
    }
    return switch ((method, route)) {
      ('GET', '/api/state') => state,
      ('POST', '/api/connect') => await connect.future,
      ('POST', '/api/diagnose') => {
          'node': '入口 · Example A → Example B · 出口',
          'temporary': true,
          'egress': {
            'ipv4': '192.0.2.8',
            'ipv6': '2001:db8:1111:1234:2345:6789:abcd:89ef'
          },
          'quality': {
            'ipType': '数据中心网络',
            'fraudScore': 81,
            'riskLevel': '高风险',
            'isHosting': true,
            'isProxy': true,
            'isVpn': true,
            'isTor': true
          },
          'sites': [
            {
              'name': '服务可用性检测',
              'state': 'redirect',
              'httpCode': 302,
              'latencyMs': 1234,
              'detail': '站点跳转到身份验证页面'
            },
          ],
        },
      ('POST', '/api/disconnect') => await disconnect.future,
      ('GET', '/api/diagnostics/replay') => {
        'captures': [
          {'at': 1773811200000, 'incident': 'remote_refused', 'cause': 'target',
           'confidence': 'low', 'complete': true, 'os': 10061,
           'samples': [
             {'at':1773811197000,'up':2300,'down':710,'connections':12},
             {'at':1773811203000,'up':990,'down':88,'connections':18,'switched':true},
           ]},
          {'at': 1773811000000, 'incident': 'proxy_refused', 'cause': 'proxy',
           'confidence': 'high', 'complete': true, 'os': 10061, 'samples': []}
        ]
      },
      ('GET', '/api/traffic/storage') => {'days':0, 'bytes':209715200, 'rows':800000},
      ('GET', final url) when url.startsWith('/api/traffic/usage?') => {
        'rows': [
          {'chain':'JP x0.8 → RN2','upload':2000000,'download':3000000},
          {'chain':'SmartVPN','upload':512},
        ]
      },
      ('GET', final url) when url.startsWith('/api/traffic/history?') => {
          'rows': [],
          'group': 'app',
          'archived': true,
        },
      ('PUT', '/api/tuning') => save({'tuning': body!}),
      ('GET', '/api/subscriptions') => {
          'subscriptions': [],
          'running': state['connected'] == true,
        },
      ('GET', '/api/nodes') => {'nodes': nodes},
      ('GET', '/api/nodes/probes') => {'results': []},
      ('GET', '/api/regions') => {'lockedRegion': state['lockedRegion']},
      ('GET', '/api/tun') => {'mode': state['connectionMode']},
      ('GET', '/api/subscription/policy') => {'groups': [], 'rules': []},
      ('GET', '/api/cfnext/panels') => {'panels': []},
      ('GET', '/api/events?include=logs') => {
          'events': [],
          'serviceLogs': [],
          'kernelLogs': []
        },
      ('POST', '/api/nodes/chain/probe') => await probe.future,
      ('POST', '/api/nodes/warp') => warp(body!),
      ('PUT', '/api/settings') => save(body!),
      ('PUT', '/api/adaptive') => save({'adaptive': body!}),
      _ => throw UnsupportedError('$method $route'),
    };
  }

  Map<String, dynamic> save(Map<String, dynamic> patch) {
    patches.add(patch);
    state.addAll(patch);
    return {'ok': true};
  }
}

Future<_Service> _pumpHome(WidgetTester tester, Map<String, dynamic> state,
    {Size size = const Size(360, 640),
    List<Map<String, dynamic>> nodes = const [
      {'name': 'A', 'type': 'vless'}
    ]}) async {
  tester.view.physicalSize = size;
  tester.view.devicePixelRatio = 1;
  addTearDown(tester.view.resetPhysicalSize);
  addTearDown(tester.view.resetDevicePixelRatio);
  final service = _Service(state, nodes);
  const lifecycle = MethodChannel('smartvpn/lifecycle');
  final channels = tester.binding.defaultBinaryMessenger;
  channels.setMockMethodCallHandler(
      lifecycle,
      (call) async => switch (call.method) {
            'getPetSettings' => {'enabled': false},
            'startupConnect' => false,
            'setStatus' => service.tray.add(
                Map<Object?, Object?>.from(call.arguments as Map)),
            _ => throw UnsupportedError(call.method),
          });
  addTearDown(() => channels.setMockMethodCallHandler(lifecycle, null));
  await tester.pumpWidget(MaterialApp(
    theme: Tokens.theme(),
    home: HomePage(serviceRequest: service.request),
  ));
  await tester.pumpAndSettle();
  return service;
}

Future<void> tap(WidgetTester tester, Finder target) async {
  await tester.ensureVisible(target);
  await tester.pumpAndSettle();
  await tester.tap(target);
  await tester.pumpAndSettle();
}

Finder nav(String label) =>
    find.descendant(of: find.byType(NavigationBar), matching: find.text(label));

void main() {
  for (final (size, scale, platform) in const [
    (Size(320, 720), 2.0, TargetPlatform.android),
    (Size(640, 320), 1.3, TargetPlatform.android),
    (Size(839, 840), 1.4, TargetPlatform.android),
    (Size(840, 720), 1.4, TargetPlatform.windows),
    (Size(1280, 840), 1.5, TargetPlatform.windows),
  ]) {
    testWidgets('terminal workflows fit $size at $scale', (tester) async {
      tester.platformDispatcher.textScaleFactorTestValue = scale;
      addTearDown(tester.platformDispatcher.clearTextScaleFactorTestValue);
      await _pumpHome(
          tester,
          {
            'connected': true,
            'connectionMode':
                platform == TargetPlatform.windows ? 'tun' : 'vpn',
            'tunActive': true,
            'lockedRegion': '日本',
            'chain': {
              'enabled': true,
              'name': '专线',
              'hops': ['A', 'B']
            },
            'chains': {
              '专线': ['A', 'B']
            },
            'chainSessions': {
              '专线': {'B': 'keepalive'}
            },
            'routing': {
              'active': ['A', 'B']
            },
          },
          size: size,
          nodes: const [
            {'name': 'A', 'type': 'trojan'},
            {'name': 'B', 'type': 'hysteria2'},
            {
              'name': '长节点名 · 02 · service edge name',
              'type': 'socks5',
              'manual': true
            },
          ]);
      await tap(tester, find.text('代理链 (2跳)'));
      await tap(tester, find.text('查看 / 编辑'));
      final toggle = find.text('QUIC 长连接保活');
      final viewport = find
          .descendant(
              of: find.byType(ReorderableListView),
              matching: find.byType(Scrollable))
          .first;
      await tester.scrollUntilVisible(toggle, 150, scrollable: viewport);
      await tester.pumpAndSettle();
      expect(toggle.hitTestable(), findsOneWidget);
      await tap(tester, find.byTooltip('取消并返回'));
      await tester.pageBack();
      await tester.pumpAndSettle();
      for (final (i, label) in ['线路', '订阅', '流量', '保护策略', '工具', '日志'].indexed) {
        if (size.width < Tokens.mobileBreakpoint) {
          if (i > 2) {
            await tap(tester, nav('更多'));
            await tap(tester, find.text(i == 5 ? '日志中心' : label).last);
          } else {
            await tap(tester, nav(label));
          }
        } else {
          await tap(tester, find.byTooltip('$label  Ctrl+${i + 2}'));
        }
        expect(find.byTooltip('返回总览'), findsOneWidget, reason: label);
      }
      expect(find.byTooltip('刷新日志'), findsOneWidget);
    }, variant: TargetPlatformVariant.only(platform));
  }
  testWidgets('Android cold layout recovers from a zero-sized initial view',
      (tester) async {
    await _pumpHome(tester, {'connectionMode': 'vpn'},
        size: Size.zero, nodes: const []);
    tester.view.physicalSize = const Size(384, 832);
    await tester.pumpAndSettle();
    expect(find.text('导入订阅链接').hitTestable(), findsOneWidget);
    expect(find.text('启动代理连接'), findsNothing);
    await tap(tester, nav('线路'));
    expect(find.text('搜索节点名称'), findsOneWidget);
    expect(find.byType(TextField).hitTestable(), findsOneWidget);
    expect(tester.takeException(), isNull);
  }, variant: TargetPlatformVariant.only(TargetPlatform.android));

  Future<void> ctrl(WidgetTester tester, LogicalKeyboardKey key) async {
    await tester.sendKeyDownEvent(LogicalKeyboardKey.controlLeft);
    await tester.sendKeyEvent(key);
    await tester.sendKeyUpEvent(LogicalKeyboardKey.controlLeft);
    await tester.pumpAndSettle();
  }

  testWidgets(
      'Windows shortcuts keep the route search through resize and respect modals',
      (tester) async {
    await _pumpHome(tester, {},
        size: const Size(1280, 800),
        nodes: const [
          {'name': 'Tokyo', 'type': 'vless'},
          {'name': 'Osaka', 'type': 'trojan'},
        ]);
    await ctrl(tester, LogicalKeyboardKey.keyF);
    expect(find.byType(EditableText), findsOneWidget);
    await tester.enterText(find.byType(TextField), 'Osaka');
    await tester.pumpAndSettle();
    for (final width in [840.0, 839.0, 600.0, 599.0]) {
      tester.view.physicalSize = Size(width, 790);
      await tester.pumpAndSettle();
      final field = tester.widget<EditableText>(find.byType(EditableText));
      expect(field.focusNode.hasFocus, isTrue);
      expect(field.controller.text, 'Osaka');
      expect(find.text('1 / 2'), findsOneWidget);
      expect(find.byType(NavigationBar),
          width < 600 ? findsOneWidget : findsNothing);
    }
    await tester.sendKeyEvent(LogicalKeyboardKey.escape);
    await tester.pumpAndSettle();
    expect(find.text('Tokyo'), findsOneWidget);
    await tap(tester, find.byTooltip('线路工具'));
    await ctrl(tester, LogicalKeyboardKey.digit3);
    expect(find.text('按来源'), findsOneWidget);
    await tester.binding.handlePopRoute();
    await tester.pumpAndSettle();
    expect(find.text('搜索节点名称'), findsOneWidget);
    await ctrl(tester, LogicalKeyboardKey.digit1);
    expect(find.text('启动代理连接'), findsOneWidget);
    await ctrl(tester, LogicalKeyboardKey.digit2);
    expect(find.text('搜索节点名称'), findsOneWidget);
    expect(tester.takeException(), isNull);
  }, variant: TargetPlatformVariant.only(TargetPlatform.windows));

  testWidgets(
      'Android Back returns to overview and restores the expanded section',
      (tester) async {
    await _pumpHome(tester, {'connectionMode': 'vpn'},
        size: const Size(390, 844));
    await tap(tester, find.text('高级与系统设置'));
    final port = find.text('代理端口（HTTP / SOCKS5）');
    await tester.ensureVisible(port);
    await tester.pumpAndSettle();
    expect(port.hitTestable(), findsOneWidget);
    await tap(tester, nav('线路'));
    await tester.binding.handlePopRoute();
    await tester.pumpAndSettle();
    expect(port.hitTestable(), findsOneWidget);
    expect(tester.takeException(), isNull);
  }, variant: TargetPlatformVariant.only(TargetPlatform.android));

  testWidgets(
      'empty profile gives setup actions without attempting a connection',
      (tester) async {
    final service =
        await _pumpHome(tester, {'connectionMode': 'vpn'}, nodes: const []);
    expect(find.text('启动代理连接'), findsNothing);
    expect(find.text('添加自定义节点'), findsOneWidget);
    await tap(tester, find.text('导入订阅链接'));
    expect(find.text('内核与底层环境'), findsOneWidget);
    expect(service.patches, isEmpty);
    expect(tester.takeException(), isNull);
  }, variant: TargetPlatformVariant.only(TargetPlatform.android));

  testWidgets(
      'chain recovery opens and runs one path check without changing the route',
      (tester) async {
    final service = await _pumpHome(
        tester,
        {
          'connectionMode': 'vpn',
          'connected': true,
          'tunActive': true,
          'routing': {
            'active': ['A', 'B'],
            'chainIssue': '第二跳超时',
            'chainRetrying': true
          },
        },
        size: const Size(360, 760));
    await tap(tester, find.text('检查当前路径'));
    expect(service.routeChecks, 1);
    expect(find.text('VPN 路径检查').hitTestable(), findsOneWidget);
    expect(tester.getTopLeft(find.text('VPN 路径检查')).dy, lessThan(140));
    expect(find.text('网速检测').hitTestable(), findsNothing);
    expect(find.text('未收到响应').hitTestable(), findsOneWidget);
    expect(find.text('已连接'), findsNothing);
    await tap(tester, find.byTooltip('返回总览'));
    expect(find.text('代理链异常'), findsOneWidget);
    expect(service.patches, isEmpty);
    expect(tester.takeException(), isNull);
  }, variant: TargetPlatformVariant.only(TargetPlatform.android));

  testWidgets(
      'a pending check leaves Disconnect enabled and rejects obsolete results',
      (tester) async {
    final service = await _pumpHome(
        tester,
        {
          'connectionMode': 'vpn',
          'connected': true,
          'tunActive': true,
          'routing': {
            'active': ['A', 'B'],
            'chainIssue': '第二跳超时'
          },
        },
        size: const Size(390, 844));
    final response =
        service.pendingRouteCheck = Completer<Map<String, dynamic>>();
    await tap(tester, find.text('检查当前路径'));
    expect(find.text('正在检查路径…').hitTestable(), findsOneWidget);
    expect(
        tester
            .widget<OutlinedButton>(
                find.widgetWithText(OutlinedButton, '正在检查路径…'))
            .onPressed,
        isNull);
    await tap(tester, find.byTooltip('返回总览'));
    await tap(tester, find.text('断开代理连接'));
    expect(find.text('正在断开'), findsWidgets);
    service.state
        .addAll({'connected': false, 'tunActive': false, 'routing': {}});
    service.disconnect.complete({'ok': true});
    await tester.pumpAndSettle();
    response.complete({
      'active': true,
      'checks': [
        {'name': '旧路径', 'state': 'ok', 'detail': '旧路径正常'}
      ]
    });
    await tester.pumpAndSettle();
    await tap(tester, find.text('诊断与工具'));
    expect(find.text('旧路径正常'), findsNothing);
    expect(find.text('检查期间连接或线路已变化，请重新检查。'), findsOneWidget);
    expect(service.routeChecks, 1);
    expect(tester.takeException(), isNull);
  }, variant: TargetPlatformVariant.only(TargetPlatform.android));

  testWidgets(
      'path check reports an invalid service response and can be retried',
      (tester) async {
    final service = await _pumpHome(tester, {
      'connectionMode': 'vpn',
      'connected': true,
      'tunActive': true,
      'routing': {'chainIssue': '第二跳超时'},
    });
    final response =
        service.pendingRouteCheck = Completer<Map<String, dynamic>>();
    await tap(tester, find.text('检查当前路径'));
    response.complete({'active': true, 'checks': []});
    await tester.pumpAndSettle();
    expect(find.textContaining('路径检查响应缺少有效的检查项'), findsOneWidget);
    service.pendingRouteCheck = null;
    await tap(tester, find.text('检查路径'));
    expect(find.textContaining('路径检查响应缺少有效的检查项'), findsNothing);
    expect(find.text('未收到响应'), findsOneWidget);
    expect(find.text('未通过'), findsOneWidget);
    expect(service.routeChecks, 2);
  }, variant: TargetPlatformVariant.only(TargetPlatform.android));

  testWidgets(
      'tapping telemetry values opens traffic without changing the route',
      (tester) async {
    final service = await _pumpHome(tester, {
      'connectionMode': 'vpn',
      'connected': true,
      'tunActive': true,
    });
    expect(find.textContaining('按分流规则选择出口'), findsOneWidget);
    expect(find.text('0 个连接'), findsOneWidget);
    await tap(tester, find.text('本次下行'));
    expect(find.text('前置用量与额度'), findsOneWidget);
    expect(service.trafficRequests, contains('/api/traffic'));
    expect(service.patches, isEmpty);
  }, variant: TargetPlatformVariant.only(TargetPlatform.android));

  Future<_Service> openChains(
      WidgetTester tester, TargetPlatform platform) async {
    final android = platform == TargetPlatform.android;
    final service = await _pumpHome(
        tester,
        {
          'connectionMode': android ? 'vpn' : 'tun',
          'connected': true,
          'tunActive': true,
          'edition': 'rust-pure',
          'kernel': android ? 'smartvpn-engine' : 'clash-rs',
          'chain': {
            'enabled': true,
            'name': '主链',
            'hops': ['A', 'B']
          },
          'chains': {
            '主链': ['A', 'B'],
            '备用链': ['B', 'A']
          },
          'chainSessions': {
            '主链': {'B': 'keepalive'}
          },
          'chainBackups': <String, dynamic>{},
        },
        size: const Size(390, 844),
        nodes: const [
          {'name': 'A', 'type': 'socks5'},
          {'name': 'B', 'type': 'hysteria2'},
        ]);
    await tap(tester, find.text('代理链 (2跳)'));
    return service;
  }

  for (final platform in [TargetPlatform.windows, TargetPlatform.android]) {
    testWidgets(
        'draft name conflicts and the save action match the $platform host',
        (tester) async {
      final service = await openChains(tester, platform);
      await tap(tester, find.text('查看 / 编辑').first);
      expect(
          tester
              .widget<FilledButton>(find.widgetWithText(FilledButton, '保存'))
              .onPressed,
          isNull);
      await tester.enterText(find.byType(TextField), '  备用链  ');
      await tester.pumpAndSettle();
      await tap(tester, find.text('保存'));
      expect(find.text('代理链名称已存在，请使用其他名称'), findsOneWidget);
      expect(service.profileWrites, isEmpty);
      await tap(tester, find.byTooltip('取消并返回'));
      await tap(tester, find.text('放弃改动'));
      await tap(tester, find.text('查看 / 编辑').last);
      final android = platform == TargetPlatform.android;
      expect(find.text(android ? '保存并选用' : '保存'), findsOneWidget);
      await tester.enterText(find.byType(TextField), '备用二');
      await tester.pumpAndSettle();
      await tap(tester, find.text(android ? '保存并选用' : '保存'));
      if (android) {
        expect(service.profileWrites, isEmpty);
        await tap(tester, find.text('继续编辑'));
        expect(find.text('备用二'), findsOneWidget);
        await tap(tester, find.text('保存并选用'));
        await tap(tester, find.text('保存并应用'));
      }
      expect(service.profileWrites, [
        {
          'original': '备用链',
          'name': '备用二',
          'hops': ['B', 'A'],
          'sessions': {},
          'backups': {}
        },
      ]);
      expect(tester.takeException(), isNull);
    }, variant: TargetPlatformVariant.only(platform));
  }

  testWidgets(
      'switching a live saved chain can be cancelled before a single write',
      (tester) async {
    final service = await openChains(tester, TargetPlatform.android);
    await tap(tester, find.text('选用'));
    await tap(tester, find.text('保持当前线路'));
    expect(service.profileWrites, isEmpty);
    await tap(tester, find.text('选用'));
    await tap(tester, find.text('确认切换'));
    expect(service.profileWrites, [
      {
        'name': '备用链',
        'hops': ['B', 'A'],
        'enabled': true
      }
    ]);
    expect(tester.getTopLeft(find.text('备用链')).dy,
        lessThan(tester.getTopLeft(find.text('主链')).dy));
    expect(tester.takeException(), isNull);
  }, variant: TargetPlatformVariant.only(TargetPlatform.android));

  testWidgets('populated diagnostic report fits large text and a small phone',
      (tester) async {
    tester.platformDispatcher.textScaleFactorTestValue = 2;
    addTearDown(tester.platformDispatcher.clearTextScaleFactorTestValue);
    await _pumpHome(tester, {'connectionMode': 'vpn'},
        size: const Size(320, 720));
    await tap(tester, find.text('诊断与工具'));
    await tap(tester, find.text('开始检测'));
    expect(find.text('数据中心网络'), findsOneWidget);
    expect(find.text('站点跳转到身份验证页面'), findsOneWidget);
    expect(find.text('1234 ms'), findsOneWidget);
    expect(find.textContaining('302'), findsOneWidget);
  }, variant: TargetPlatformVariant.only(TargetPlatform.android));

  testWidgets('Android primary actions meet the 48 dp touch target guideline',
      (tester) async {
    await _pumpHome(
        tester,
        {
          'connectionMode': 'vpn',
          'connected': true,
          'tunActive': true,
          'chain': {
            'enabled': true,
            'name': '主链',
            'hops': ['A', 'B']
          },
          'chains': {
            '主链': ['A', 'B']
          },
          'chainSessions': {
            '主链': {'B': 'keepalive'}
          },
        },
        size: const Size(390, 844),
        nodes: const [
          {'name': 'A', 'type': 'socks5'},
          {'name': 'B', 'type': 'hysteria2'},
        ]);
    await expectLater(tester, meetsGuideline(androidTapTargetGuideline));
    await tap(tester, nav('线路'));
    await expectLater(tester, meetsGuideline(androidTapTargetGuideline));
    await tap(tester, find.text('代理链 (2跳)'));
    await expectLater(tester, meetsGuideline(androidTapTargetGuideline));
    await tap(tester, find.text('查看 / 编辑'));
    await expectLater(tester, meetsGuideline(androidTapTargetGuideline));
  }, variant: TargetPlatformVariant.only(TargetPlatform.android));

  testWidgets(
      'switching from a chain requires explicit confirmation and keeps the saved chain',
      (tester) async {
    final service = await _pumpHome(tester, {
      'chain': {
        'name': '一号',
        'enabled': true,
        'hops': ['A', 'B']
      },
      'chains': {
        '一号': ['A', 'B']
      },
    }, nodes: const [
      {'name': 'A', 'type': 'vless'},
      {'name': 'B', 'type': 'hysteria2'},
    ]);
    await tap(tester, nav('线路'));
    await tap(tester, find.byTooltip('选用 B'));
    await tap(tester, find.text('保留代理链'));
    expect(service.selection, isEmpty);
    expect(find.text('代理链 (2跳)'), findsOneWidget);
    await tap(tester, find.byTooltip('选用 B'));
    await tap(tester, find.text('改用单节点'));
    expect(service.selection, ['B']);
    expect(find.text('已选'), findsOneWidget);
    expect(find.text('代理链 (2跳)'), findsNothing);
    expect(service.state['chains'], {
      '一号': ['A', 'B']
    });
    expect(tester.takeException(), isNull);
  });

  for (final (size, platform) in [
    (const Size(683, 360), TargetPlatform.android),
    (const Size(780, 398), TargetPlatform.android),
    (const Size(780, 398), TargetPlatform.windows),
  ]) {
    testWidgets('route tools remain reachable in a short viewport $size',
        (tester) async {
      await _pumpHome(tester, {}, size: size);
      await tap(
          tester,
          size.width < Tokens.mobileBreakpoint
              ? nav('线路')
              : find.text('线路').first);
      final button = find.descendant(
          of: find.byKey(const ValueKey('A')),
          matching: find.byTooltip('更多节点工具'));
      final viewport = find
          .descendant(
              of: find.byType(CustomScrollView),
              matching: find.byType(Scrollable))
          .first;
      await tester.scrollUntilVisible(button, 100, scrollable: viewport);
      await tester.pumpAndSettle();
      expect(button.hitTestable(), findsOneWidget);
      await tap(tester, button);
      expect(find.text('分享节点'), findsOneWidget);
      expect(tester.takeException(), isNull);
    }, variant: TargetPlatformVariant.only(platform));
  }

  testWidgets('resizing the route viewport keeps search focus and text',
      (tester) async {
    await _pumpHome(tester, {}, size: const Size(390, 844));
    await tap(tester, nav('线路'));
    await tester.enterText(find.byType(TextField), 'A');
    await tester.pumpAndSettle();
    final field = tester.state<EditableTextState>(find.byType(EditableText));
    expect(field.widget.focusNode.hasFocus, isTrue);
    tester.view.viewInsets = const FakeViewPadding(bottom: 440);
    addTearDown(tester.view.resetViewInsets);
    await tester.pumpAndSettle();
    expect(tester.state<EditableTextState>(find.byType(EditableText)),
        same(field));
    expect(field.widget.focusNode.hasFocus, isTrue);
    expect(field.widget.controller.text, 'A');
    expect(find.text('1 / 1'), findsOneWidget);
    expect(tester.takeException(), isNull);
  }, variant: TargetPlatformVariant.only(TargetPlatform.android));

  testWidgets('Android overview keeps Windows-only controls out of the shell',
      (tester) async {
    await _pumpHome(
        tester,
        {
          'connectionMode': 'vpn',
          'adaptive': {'mode': 'fixed'},
        },
        size: const Size(390, 844));

    expect(find.text('选路模式'), findsOneWidget);
    expect(find.text('固定出口'), findsOneWidget);
    expect(find.text('系统代理'), findsNothing);
    expect(find.text('TUN 全设备'), findsNothing);
    expect(find.text('DNS 防泄露'), findsOneWidget);
    expect(find.byIcon(TerminalIcons.latency), findsOneWidget);
    await tap(tester, nav('更多'));
    expect(find.text('阿米娅桌面助手'), findsNothing);
    expect(find.text('保护策略'), findsOneWidget);
    expect(tester.takeException(), isNull);
  }, variant: TargetPlatformVariant.only(TargetPlatform.android));

  testWidgets('widest phone and smallest desktop share navigation state',
      (tester) async {
    await _pumpHome(
        tester,
        {
          'connectionMode': 'tun',
          'adaptive': {'mode': 'manual'},
        },
        size: const Size(599, 740));
    await tap(tester, nav('更多'));
    expect(find.text('阿米娅桌面助手'), findsOneWidget);
    Navigator.of(tester.element(find.text('阿米娅桌面助手'))).pop();
    await tester.pumpAndSettle();
    await tap(tester, nav('线路'));
    expect(find.byType(NavigationBar), findsOneWidget);
    tester.view.physicalSize = const Size(600, 740);
    await tester.pumpAndSettle();
    expect(find.byType(NavigationBar), findsNothing);
    expect(find.byTooltip('桌宠设置'), findsOneWidget);
    expect(find.text('搜索节点名称'), findsOneWidget);
    await tap(tester, find.byIcon(TerminalIcons.dashboard));
    expect(find.text('系统代理'), findsOneWidget);
    expect(find.text('手动'), findsOneWidget);
    expect(tester.takeException(), isNull);
  }, variant: TargetPlatformVariant.only(TargetPlatform.windows));

  testWidgets('route mode from a newer service is identified explicitly',
      (tester) async {
    await _pumpHome(tester, {
      'adaptive': {'mode': 'unrecognised-mode'},
    });
    expect(find.text('未识别（unrecognised-mode）'), findsOneWidget);
    await tap(tester, nav('线路'));
    expect(find.text('智能选路 · 未识别（unrecognised-mode）'), findsOneWidget);
    expect(tester.takeException(), isNull);
  });

  testWidgets('overview only polls totals and live rows are built on demand',
      (tester) async {
    final service = await _pumpHome(tester, {'connected': true});
    expect(service.trafficRequests, ['/api/traffic?view=summary']);
    service.connections = List.generate(1000,
        (i) => {'target': 'target-$i.test', 'network': 'tcp', 'process': 'app'});
    await tap(tester, nav('流量'));
    expect(service.trafficRequests.last, '/api/traffic');
    expect(find.text('共 1000 条连接'), findsOneWidget);
    expect(find.text('target-999.test', skipOffstage: false), findsNothing);
    final list = find.byType(ListView);
    await tester.drag(list, const Offset(0, -1300));
    await tester.pumpAndSettle();
    final built = find.textContaining('target-', skipOffstage: false).evaluate();
    expect(built.length, inInclusiveRange(1, 30));
    await tap(tester, nav('总览'));
    expect(service.trafficRequests.last, '/api/traffic?view=summary');
    expect(tester.takeException(), isNull);
  });

  testWidgets('an in-flight summary cannot replace details after navigation',
      (tester) async {
    final service = await _pumpHome(tester, {'connected': true});
    service.connections = [
      {'target': 'active.test', 'network': 'tcp'}
    ];
    final pending = Completer<void>();
    service.pendingTraffic = pending;
    await tester.pump(const Duration(seconds: 2));
    await tap(tester, nav('流量'));
    expect(service.trafficRequests.last, '/api/traffic?view=summary');
    pending.complete();
    await tester.pumpAndSettle();
    expect(service.trafficRequests.last, '/api/traffic');
    expect(find.text('共 1 条连接'), findsOneWidget);
    await tester.drag(find.byType(ListView), const Offset(0, -700));
    await tester.pumpAndSettle();
    await tester.tap(find.text('暂停').hitTestable());
    await tester.pumpAndSettle();
    final previous = service.trafficRequests.length;
    await tester.pump(const Duration(seconds: 5));
    expect(service.trafficRequests, hasLength(previous));
    await tester.tap(find.text('继续').hitTestable());
    await tester.pumpAndSettle();
    expect(service.trafficRequests.last, '/api/traffic');
    expect(tester.takeException(), isNull);
  });

  testWidgets('paused manual refresh coalesces repeated clicks during a read',
      (tester) async {
    final service = await _pumpHome(tester, {'connected': true});
    await tap(tester, nav('流量'));
    await tester.drag(find.byType(ListView), const Offset(0, -700));
    await tester.pumpAndSettle();
    await tap(tester, find.text('暂停').hitTestable());
    final before = service.trafficRequests.length;
    service.pendingTraffic = Completer<void>();
    final refresh = find.text('刷新').hitTestable().last;
    for (var i = 0; i < 3; i++) {
      await tester.tap(refresh);
      await tester.pump();
    }
    expect(service.trafficRequests, hasLength(before + 1));
    service.pendingTraffic!.complete();
    await tester.pumpAndSettle();
    expect(service.trafficRequests.skip(before),
        ['/api/traffic', '/api/traffic']);
    await tester.pump(const Duration(seconds: 6));
    expect(service.trafficRequests, hasLength(before + 2));
    expect(find.text('继续'), findsOneWidget);
    expect(tester.takeException(), isNull);
  });

  testWidgets('hidden overview stops polling and resumes with totals only',
      (tester) async {
    final service = await _pumpHome(tester, {'connected': true});
    final before = service.trafficRequests.length;
    tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.hidden);
    await tester.pump(const Duration(seconds: 8));
    expect(service.trafficRequests, hasLength(before));
    tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.resumed);
    await tester.pumpAndSettle();
    expect(service.trafficRequests.skip(before), ['/api/traffic?view=summary']);
    expect(tester.takeException(), isNull);
  });

  testWidgets('terminal art and license texts are available offline',
      (tester) async {
    await _pumpHome(tester, {'connectionMode': 'vpn'});
    final manifest = await AssetManifest.loadFromAssetBundle(rootBundle);
    expect(manifest.listAssets(), contains('assets/relay_station.jpg'));
    expect(await rootBundle.loadString('assets/licenses/Barlow-OFL.txt'),
        contains('SIL OPEN FONT LICENSE'));
    expect(await rootBundle.loadString('assets/licenses/Tabler-MIT.txt'),
        contains('MIT License'));
    await tap(tester, find.text('高级与系统设置'));
    await tap(tester, find.text('开源许可'));
    expect(find.byType(LicensePage), findsOneWidget);
    expect(tester.takeException(), isNull);
  }, variant: TargetPlatformVariant.only(TargetPlatform.android));

  testWidgets('connection action tracks the operation and actual system state',
      (tester) async {
    final service = await _pumpHome(tester, {
      'connectionMode': 'tun',
      'selectedNode': 'A',
    });
    await tester.tap(find.text('启动代理连接'));
    await tester.pump();
    expect(find.text('正在连接'), findsWidgets);
    expect(find.byIcon(Icons.verified_user_outlined), findsNothing);
    expect(
        tester
            .widget<FilledButton>(find.widgetWithText(FilledButton, '正在连接'))
            .onPressed,
        isNull);
    service.state.addAll({
      'connected': true,
      'tunActive': true,
      'activeNode': 'A',
      'routing': {
        'active': ['A', 'B', 'C']
      },
    });
    service.connect.complete({'ok': true});
    await tester.pumpAndSettle();
    expect(find.text('已连接 · TUN 全设备'), findsOneWidget);
    expect(find.text('当前线路'), findsOneWidget);
    expect(find.text('3 跳'), findsOneWidget);
    expect(find.byIcon(Icons.verified_user_outlined), findsOneWidget);
    await tester.tap(find.text('断开代理连接'));
    await tester.pump();
    expect(find.text('正在断开'), findsWidgets);
    expect(find.byIcon(Icons.verified_user_outlined), findsNothing);
    service.state.addAll({'connected': false, 'tunActive': false});
    service.disconnect.complete({'ok': true});
    await tester.pumpAndSettle();
    expect(find.text('启动代理连接'), findsOneWidget);
    expect(find.text('3 跳'), findsNothing);
    expect(find.text('正在断开'), findsNothing);
    expect(tester.takeException(), isNull);
  });

  testWidgets('recovery has a single desktop heading and agrees with tray',
      (tester) async {
    final service = await _pumpHome(
        tester,
        {
          'connected': true,
          'activeNode': 'A',
          'connectionMode': 'tun',
          'tunActive': true,
          'tunnelHealth': {'recovering': true},
        },
        size: const Size(1180, 800));
    expect(find.text('恢复中'), findsOneWidget);
    expect(find.text('已连接'), findsNothing);
    expect(service.tray.last['tooltip'], 'SmartVPN · 恢复中');
    // The native menu still needs to offer Disconnect during recovery.
    expect(service.tray.last['connected'], isTrue);
    await tester.tap(find.text('断开代理连接'));
    await tester.pump();
    expect(find.text('正在断开'), findsNWidgets(2));
    service.state.addAll({
      'connected': false,
      'tunActive': false,
      'tunnelHealth': <String, dynamic>{},
    });
    service.disconnect.complete({'ok': true});
    await tester.pumpAndSettle();
    expect(service.tray.last['tooltip'], 'SmartVPN · 未连接');
    expect(service.tray.last['connected'], isFalse);
    expect(tester.takeException(), isNull);
  });

  testWidgets('failed connection releases the button and reports the error',
      (tester) async {
    final service = await _pumpHome(tester, {'selectedNode': 'A'});
    await tester.tap(find.text('启动代理连接'));
    await tester.pump();
    service.connect.completeError(Exception('测试线路不可用'));
    await tester.pumpAndSettle();
    expect(find.text('测试线路不可用'), findsOneWidget);
    expect(find.text('正在连接'), findsNothing);
    expect(find.byIcon(Icons.verified_user_outlined), findsNothing);
    expect(
        tester
            .widget<FilledButton>(find.widgetWithText(FilledButton, '启动代理连接'))
            .onPressed,
        isNotNull);
  });

  testWidgets('chain renewal keeps the tunnel available for disconnect',
      (tester) async {
    await _pumpHome(tester, {
      'connected': true,
      'connectionMode': 'tun',
      'tunActive': true,
      'activeNode': 'A',
      'routing': {
        'active': ['A', 'B'],
        'chainIssue': 'AnyTLS 节点的 TLS 握手超时',
        'chainRetrying': true,
      },
    });
    expect(find.textContaining('VPN 仍开启，正在按原代理链重连。'), findsOneWidget);
    expect(find.textContaining('新请求会重新建立会话'), findsNothing);
    expect(find.text('断开代理连接'), findsOneWidget);
    expect(find.byIcon(Icons.verified_user_outlined), findsNothing);
  });

  for (final (label, state) in <(String, Map<String, dynamic>)>[
    ('已阻断', {'blocked': true}),
    (
      '恢复中',
      {
        'tunnelHealth': {'recovering': true}
      }
    ),
    (
      '已中断',
      {
        'tunnelHealth': {'failed': true}
      }
    ),
    ('代理未生效', {'tunActive': false}),
    (
      '代理链异常',
      {
        'routing': {
          'active': ['A', 'B'],
          'chainIssue': '代理链建连超时',
          'chainRetrying': false,
        }
      }
    ),
  ]) {
    testWidgets('no protected indicator when $label', (tester) async {
      await _pumpHome(tester, {
        'connected': true,
        'connectionMode': 'tun',
        'tunActive': true,
        'activeNode': 'A',
        'routing': {
          'active': ['A', 'B']
        },
        ...state,
      });
      expect(find.text(label), findsWidgets);
      if (label == '代理链异常') {
        expect(find.textContaining('代理链建连超时。VPN 仍开启'), findsOneWidget);
        expect(find.textContaining('新请求会重新建立会话'), findsOneWidget);
        expect(find.text('断开代理连接'), findsOneWidget);
      }
      expect(find.byIcon(Icons.verified_user_outlined), findsNothing);
      expect(find.text('当前线路'), findsNothing);
      await tap(tester, nav('线路'));
      expect(find.text('使用中'), findsNothing);
      expect(find.text('前置 1'), findsNothing);
      expect(tester.takeException(), isNull);
    });
  }

  testWidgets('node actions stay with their node when search changes the list',
      (tester) async {
    await _pumpHome(
        tester,
        {
          'connected': true,
          'connectionMode': 'vpn',
          'tunActive': true,
          'routing': {
            'active': ['A', 'B']
          },
        },
        nodes: const [
          {'name': 'A', 'type': 'vless'},
          {'name': 'B', 'type': 'trojan'},
        ],
        size: const Size(390, 844));
    await tap(tester, nav('线路'));
    expect(find.text('前置 1'), findsOneWidget);
    expect(find.text('出口'), findsOneWidget);
    expect(find.text('测单节点'), findsNWidgets(2));
    expect(find.text('分享节点'), findsNothing);
    await tap(tester, find.byTooltip('更多节点工具').first);
    expect(find.text('分享节点'), findsOneWidget);
    expect(find.text('IP 检测'), findsOneWidget);
    await tester.enterText(find.byType(TextField), 'B');
    await tester.pumpAndSettle();
    expect(find.text('1 / 2'), findsOneWidget);
    expect(find.text('前置 1'), findsNothing);
    expect(find.text('分享节点'), findsNothing);
    await tap(tester, find.byTooltip('清除搜索'));
    expect(find.text('前置 1'), findsOneWidget);
    expect(find.text('出口'), findsOneWidget);
    expect(tester.takeException(), isNull);
  });

  testWidgets('reduced motion and large text on a 320px phone', (tester) async {
    tester.platformDispatcher.accessibilityFeaturesTestValue =
        const FakeAccessibilityFeatures(disableAnimations: true);
    tester.platformDispatcher.textScaleFactorTestValue = 1.4;
    addTearDown(tester.platformDispatcher.clearAccessibilityFeaturesTestValue);
    addTearDown(tester.platformDispatcher.clearTextScaleFactorTestValue);
    await _pumpHome(
        tester,
        {
          'connected': true,
          'connectionMode': 'vpn',
          'tunActive': true,
          'routing': {
            'active': ['A', 'Long overseas node name 02', 'C']
          },
        },
        size: const Size(320, 760));
    expect(find.text('3 跳'), findsOneWidget);
    final animations = tester.widgetList<TweenAnimationBuilder<double>>(
        find.byType(TweenAnimationBuilder<double>));
    expect(animations.length, greaterThanOrEqualTo(3));
    expect(animations.every((a) => a.duration == Duration.zero), isTrue);
    await tap(tester, nav('线路'));
    await tap(tester, find.byTooltip('更多节点工具'));
    final rotation = tester.widget<AnimatedRotation>(find.descendant(
      of: find.byTooltip('收起节点工具'),
      matching: find.byType(AnimatedRotation),
    ));
    expect(rotation.duration, Duration.zero);
    expect(tester.takeException(), isNull);
  });

  testWidgets('fixed exit warning, browser test settings and outage replay at 360 px', (tester) async {
    await _pumpHome(tester, {
      'connected':true,'activeNode':'JP → RN2','mixedPort':17890,
      'connectionMode':'tun','tunActive':true,
      'tunnelHealth':{
        'isolatedFlows':0, 'refusedConnections':1,
        'localRefusedConnections':0, 'remoteRefusedConnections':1,
        'proxyRefusedConnections':0, 'proxyConnectFailures':0
      },
      'adaptive':{'mode':'fixed','strategy':'economy'},
      'tuning':{'strictExit':true},
      'routing':{'active':['JP','RN2'],'network':'wifi',
        'exit':{'blocked':true,'state':'drift','lastVerified':'2026-03-08T09:10:11Z'}}
    });
    expect(find.textContaining('偏离本次连接'), findsOneWidget);
    expect(find.textContaining('严格模式已暂停'), findsOneWidget);
    await tap(tester, find.text('诊断与工具'));
    await tap(tester, find.text('大文件传输稳定性'));
    await tap(tester, find.text('双向并发'));
    await tap(tester, find.descendant(of: find.byType(AlertDialog), matching: find.text('100 MB')));
    expect(find.textContaining('预计载荷 200 MB'), findsOneWidget);
    await tap(tester, find.text('关闭'));
    await tap(tester, find.text('故障回放与脱敏导出'));
    expect(find.textContaining('目标服务   ·   置信度 低'), findsOneWidget);
    await tap(tester, find.text('逐点记录'));
    expect(find.textContaining('切换路径'), findsOneWidget);
    await tap(tester, find.descendant(
      of: find.byType(AlertDialog), matching: find.byType(ChoiceChip),
    ).last);
    expect(find.textContaining('代理节点拒绝连接'), findsOneWidget);
    expect(find.textContaining('代理节点建连   ·   置信度 高'), findsOneWidget);
    await tap(tester, find.text('完成'));
    expect(tester.takeException(),isNull);
  });

  testWidgets('storage keeps detail by default, usage excludes legacy and supports editing', (tester) async {
    final service=await _pumpHome(tester, {});
    await tap(tester, nav('流量'));
    await tap(tester, find.text('历史存储与整理'));
    expect(find.text('当前保留全部明细'),findsOneWidget);
    await tap(tester,find.text('仅整理一次'));
    expect(find.textContaining('永久删除'),findsOneWidget);
    await tap(tester,find.text('取消'));
    await tap(tester,find.text('完成'));
    expect(service.patches,isEmpty);
    await tap(tester,find.text('前置用量与额度'));
    expect(find.text('未区分前置'),findsOneWidget);
    await tap(tester,find.text('倍率 ×0.8 · 编辑'));
    await tester.enterText(find.byType(TextFormField), '0.4');
    await tap(tester,find.text('保存'));
    expect(service.patches.single['tuning']['rates']['JP x0.8'],0.4);
    expect(tester.takeException(),isNull);
  });

  testWidgets('economic selection does not change the configured fixed exit', (tester) async {
    final service=await _pumpHome(tester, {'adaptive':{'mode':'fixed','strategy':'stability','hedgeMs':500}});
    await tap(tester,nav('线路'));
    await tap(tester,find.text('智能选路 · 固定出口'));
    await tap(tester,find.text('经济优先'));
    await tap(tester,find.text('应用策略'));
    expect(service.patches.single['adaptive'],{'mode':'fixed','strategy':'economy','hedgeMs':500,'energy':'balanced'});
    expect(tester.takeException(),isNull);
  });

  testWidgets('adaptive controls persist fixed exit, budget and DNS delay on a phone', (tester) async {
    final service = await _pumpHome(tester, {'adaptive': {'hedgeMs': 650}});
    await tap(tester, nav('线路'));
    await tap(tester, find.text('智能选路 · 手动'));
    await tap(tester, find.text('固定出口'));
    await tap(tester, find.text('速度优先'));
    await tap(tester, find.text('省电'));
    expect(find.textContaining('不主动下载测速'), findsOneWidget);
    await tap(tester, find.text('应用策略'));
    expect(service.patches.single['adaptive'], {
      'mode': 'fixed',
      'strategy': 'speed',
      'energy': 'saver',
      'hedgeMs': 650,
    });
    expect(find.text('智能选路 · 固定出口'), findsOneWidget);
    expect(tester.takeException(), isNull);
  });

  testWidgets('desktop routing shortcuts keep DNS and energy preferences',
      (tester) async {
    final service = await _pumpHome(tester, {
      'adaptive': {
        'mode': 'manual',
        'strategy': 'latency',
        'energy': 'performance',
        'hedgeMs': 350,
      },
    }, size: const Size(1280, 800));
    await tap(tester, find.text('线路').first);
    await tap(tester, find.text('自动选择').last);
    expect(find.text('智能选路 · 自动选择'), findsOneWidget);
    await tap(tester, find.text('故障转移').last);
    expect(service.patches.last['adaptive'], {
      'mode': 'fallback',
      'strategy': 'latency',
      'energy': 'performance',
      'hedgeMs': 350,
    });
    expect(find.text('智能选路 · 故障转移'), findsOneWidget);
    expect(tester.takeException(), isNull);
  });

  testWidgets('diagnostics display the live path, recent switch and DNS stats',
      (tester) async {
    await _pumpHome(tester, {
      'connected': true,
      'activeNode': 'B → C',
      'adaptive': {'mode': 'fixed'},
      'routing': {
        'active': ['B', 'C'],
        'last': {
          'checked': 2, 'total': 2, 'latencyMs': 80, 'jitterMs': 4,
          'failures': 0, 'score': 86, 'nextSec': 60, 'exitVerified': true,
        },
        'events': [
          {'trigger': 'unhealthy', 'fromNode': 'A → C', 'toNode': 'B → C'}
        ],
      },
      'dnsStats': {
        'enabled': true, 'queries': 5, 'hits': 6, 'failures': 1,
        'refreshes': 1, 'hedges': 2, 'latencyMs': 120, 'upstreamMs': [500, 140],
      },
    });
    await tap(tester, find.text('诊断与工具'));
    expect(find.textContaining('当前路径  B → C'), findsOneWidget);
    expect(find.textContaining('缓存命中 60.0%'), findsOneWidget);
    expect(find.textContaining('Google 140 ms'), findsOneWidget);
    expect(find.textContaining('连续异常  ·  A → C'), findsOneWidget);
    expect(tester.takeException(), isNull);
  });

  testWidgets('candidate diagnostics explain a stability decision on a narrow screen',
      (tester) async {
    await _pumpHome(tester, {
      'connected': true,
      'activeNode': 'B → C',
      'adaptive': {'mode': 'fixed', 'strategy': 'stability'},
      'routing': {
        'active': ['B', 'C'],
        'last': {
          'checked': 2, 'total': 2, 'latencyMs': 800, 'jitterMs': 20,
          'failures': 0, 'score': 54, 'nextSec': 60, 'exitVerified': true,
          'candidates': [
            {'path': 'B → C', 'reason': '当前路径', 'successes': 16, 'samples': 16,
             'latencyMs': 800, 'jitterMs': 20, 'costMs': 840},
            {'path': 'A → C', 'reason': '本轮未通过', 'successes': 14, 'samples': 16,
             'latencyMs': null, 'jitterMs': null, 'costMs': null},
          ],
        },
        'events': [
          {'trigger': 'score', 'fromNode': 'A → C', 'toNode': 'B → C',
           'fromCostMs': 1240, 'toCostMs': 840},
        ],
      },
    });
    await tap(tester, find.text('诊断与工具'));
    expect(find.text('综合耗时 1240 → 840 ms'), findsOneWidget);
    await tap(tester, find.text('本轮候选 · 2 条'));
    expect(find.textContaining('本轮未通过  ·  成功 14/16'), findsOneWidget);
    expect(find.textContaining('综合 840 ms'), findsOneWidget);
    expect(find.textContaining('null ms'), findsNothing);
    expect(tester.takeException(), isNull);
  });

  testWidgets('WARP switches a saved endpoint and retests the same batch', (tester) async {
    final service = await _pumpHome(tester, {});
    final actions = <Map<String, dynamic>>[];
    const a = '192.0.2.1:2408';
    const b = '192.0.2.2:500';
    service.warp = (body) {
      actions.add(body);
      final exhausted = body['action'] == 'retest';
      return {
        'node': {'name': 'W'}, 'path': 'direct',
        'ranking': {
          'label': '直连', 'selected': actions.length == 1 ? a : b,
          'entries': [
            if (!exhausted) for (final endpoint in [a, b]) {
              'endpoint': endpoint, 'exitIp': '203.0.113.1', 'exitCountry': 'JP',
              'successes': 2, 'coldMs': 20, 'warmMs': 10, 'udpMs': 5,
            },
          ],
          'unavailable': {if (exhausted) a: 'UDP 超时', if (exhausted) b: 'UDP 超时'},
        },
      };
    };
    await tap(tester, nav('线路'));
    await tap(tester, find.byTooltip('线路工具'));
    await tap(tester, find.text('生成 WARP 节点'));
    await tap(tester, find.text('同意并生成'));
    expect(find.textContaining('日本 JP'), findsNWidgets(2));
    expect(find.textContaining('203.0.113.1'), findsNWidgets(2));
    await tap(tester, find.text('选用'));
    expect(actions.last, {'action': 'choose', 'name': 'W', 'path': 'direct', 'endpoint': b});
    expect(find.text('已选入口　$b'), findsOneWidget);
    await tap(tester, find.text('复测本批 IP'));
    expect(actions.last, {'action': 'retest', 'name': 'W', 'path': 'direct'});
    expect(find.textContaining('本批入口全部未测通'), findsOneWidget);
    expect(find.text('选用'), findsNothing);
    await tap(tester, find.text('关闭'));
    expect(tester.takeException(), isNull);
  });

  test('hotspot gateway ranks first and only usable IPv4 addresses remain', () {
    expect(rankLanIpv4Addresses([
      '10.0.0.3', '192.168.137.42', '127.1.2.3', '169.254.1.1',
      '172.16.0.1', '192.168.42.129', '192.168.43.1', '192.168.43.7',
      '198.18.0.1', '192.168.137.1', '192.168.43.1', '10.0.0.3', '172.16.0.2',
    ]), [
      '192.168.137.1', '192.168.43.1', '192.168.137.42', '192.168.42.129',
      '192.168.43.7', '10.0.0.3', '172.16.0.2',
    ]);
  });

  testWidgets('route shortcuts measure, open tools and keep the full menu',
      (tester) async {
    final service = await _pumpHome(tester, {
      'chain': {
        'enabled': true,
        'hops': ['A', 'B']
      },
    });
    await tap(tester, nav('线路'));
    final measure = find.text('测全部延迟');
    await tester.tap(measure);
    await tester.pump();
    final measuring = find.widgetWithText(OutlinedButton, '已测 0/1');
    expect(tester.widget<OutlinedButton>(measuring).onPressed, isNull);
    service.probe.complete({
      'hops': ['A'],
      'delay': 17,
      'measured': 100
    });
    await tester.pumpAndSettle();
    expect(measure, findsOneWidget);

    await tap(tester, find.text('代理链 (2跳)'));
    expect(find.text('新建代理链'), findsOneWidget);
    await tester.pageBack();
    await tester.pumpAndSettle();
    await tap(tester, find.byTooltip('线路工具'));
    await tap(tester, find.text('订阅分组与分流'));
    expect(find.text('订阅分组与分流'), findsOneWidget);
    await tester.pageBack();
    await tester.pumpAndSettle();
    await tap(tester, find.byTooltip('线路工具'));
    await tap(tester, find.text('CFNext 面板'));
    expect(find.widgetWithText(AlertDialog, 'CFNext 面板'), findsOneWidget);
    await tap(tester, find.text('关闭'));
    await tap(tester, find.byTooltip('线路工具'));
    await tap(tester, find.text('生成 WARP 节点'));
    expect(find.text('同意并生成'), findsOneWidget);
    await tap(tester, find.text('取消'));
    await tap(tester, find.byTooltip('线路工具'));
    expect(find.text('测全部节点'), findsOneWidget);
    expect(find.text('添加节点'), findsOneWidget);
    expect(tester.takeException(), isNull);
  });

  testWidgets('home route badge, lock metric, chain and diagnostics navigate',
      (tester) async {
    await _pumpHome(tester, {
      'lockedRegion': 'JP',
      'chain': {
        'enabled': true,
        'hops': ['A', 'B']
      },
    });
    for (final label in ['锁定 JP', '锁定地区']) {
      await tap(tester, find.text(label));
      expect(find.text('地区锁定'), findsOneWidget);
      await tap(tester, nav('总览'));
    }
    await tap(tester, find.text('代理链 (2跳)'));
    expect(find.text('新建代理链'), findsOneWidget);
    await tester.pageBack();
    await tester.pumpAndSettle();
    await tap(tester, find.text('诊断与工具'));
    expect(find.text('全面连接检测'), findsOneWidget);
  });

  testWidgets(
      'more sheet gives policy a full row and places tools next to logs at 360px',
      (tester) async {
    await _pumpHome(tester, {'lockedRegion': 'JP'});
    await tap(tester, nav('更多'));
    Finder card(String title) => find.widgetWithText(OutlinedButton, title);
    final region = tester.getRect(card('保护策略'));
    final tools = tester.getRect(card('工具'));
    final logs = tester.getRect(card('日志中心'));
    expect(region.left, tools.left);
    expect(region.right, logs.right);
    expect(tools.top, greaterThan(region.bottom));
    expect(tools.top, logs.top);
    expect(tools.right, lessThan(logs.left));
    expect(find.text('已锁定 JP'), findsOneWidget);
    await tap(tester, card('日志中心'));
    expect(find.byTooltip('刷新日志'), findsOneWidget);
    expect(tester.takeException(), isNull);
  });

  testWidgets('Android hotspot settings at 390px toggle and save a fixed port',
      (tester) async {
    final service = await _pumpHome(tester, {'connectionMode': 'vpn'},
        size: const Size(390, 844));
    final chip = find.widgetWithText(FilterChip, '允许局域网');
    expect(tester.widget<FilterChip>(chip).selected, isFalse);
    await tap(tester, chip);
    expect(service.patches.last, {'connectionMode': 'vpn', 'allowLan': true});
    expect(tester.widget<FilterChip>(chip).selected, isTrue);

    await tap(tester, find.text('高级与系统设置'));
    expect(find.textContaining('自动分配（允许局域网'), findsOneWidget);
    await tap(tester, find.text('代理端口（HTTP / SOCKS5）'));
    final dialog = find.byType(AlertDialog);
    final field = find.descendant(of: dialog, matching: find.byType(TextFormField));
    final save = find.descendant(of: dialog, matching: find.text('保存'));
    await tester.enterText(field, '1023');
    await tap(tester, save);
    expect(find.text('请输入 1024–65535'), findsOneWidget);
    await tester.enterText(field, '1080');
    await tap(tester, save);
    expect(service.patches.last, {'connectionMode': 'vpn', 'socksPort': 1080});
    expect(find.text('0.0.0.0:1080 · 固定（允许局域网）'), findsOneWidget);
    await tap(tester, chip);
    expect(find.text('127.0.0.1:1080 · 固定'), findsOneWidget);
    expect(tester.takeException(), isNull);
  }, variant: TargetPlatformVariant.only(TargetPlatform.android));

  testWidgets('Android shows the bound port while sharing at 390px',
      (tester) async {
    await _pumpHome(
        tester,
        {
          'connectionMode': 'vpn',
          'connected': true,
          'tunActive': true,
          'allowLan': true,
          'socksPort': 0,
          'mixedPort': 32109,
          'elevated': false,
        },
        size: const Size(390, 844));
    final lan = find.bySemanticsLabel('允许局域网');
    await tester.ensureVisible(lan);
    await tester.pumpAndSettle();
    expect(tester.getSemantics(lan).value, '已开启');
    expect(find.widgetWithText(FilterChip, '允许局域网'), findsNothing);
    await tap(tester, find.text('高级与系统设置'));
    expect(find.text('0.0.0.0:32109 · 断开后可修改'), findsOneWidget);
    expect(find.textContaining('Windows 防火墙'), findsNothing);
    expect(tester.takeException(), isNull);
  }, variant: TargetPlatformVariant.only(TargetPlatform.android));

  for (final size in [const Size(360, 640), const Size(1280, 800)]) {
    testWidgets('quick controls save changes at ${size.width}px',
        (tester) async {
      final service = await _pumpHome(
          tester,
          {
            'connectionMode': 'tun',
            'siteRoutes': [
              {
                'host': 'example.org',
                'action': 'direct',
                'includeSubdomains': true
              }
            ],
            'appGroups': [
              {
                'name': '测试',
                'enabled': true,
                'apps': ['app.exe'],
                'targetType': 'direct'
              }
            ],
          },
          size: size);
      expect(find.text('代理端口（HTTP / SOCKS5）'), findsNothing);
      for (final (label, field) in [
        ('允许局域网', 'allowLan'),
        ('国内加速', 'domesticWeb'),
        ('WebRTC 防泄露', 'webRTCProtection'),
        ('DNS 防泄露', 'dnsProtection'),
      ]) {
        await tap(tester, find.text(label));
        expect(service.patches.last, {'connectionMode': 'tun', field: true},
            reason: label);
        expect(
            tester
                .widget<FilterChip>(find.widgetWithText(FilterChip, label))
                .selected,
            isTrue);
      }
      await tap(tester, find.text('网址分流 (1)'));
      await tap(tester, find.byTooltip('删除规则'));
      await tap(tester, find.text('保存'));
      expect(service.patches.last, {'siteRoutes': []});
      expect(find.text('网址分流 (0)'), findsOneWidget);

      await tap(tester, find.text('软件分组 (1/1)'));
      await tap(
          tester,
          find.descendant(
              of: find.byType(AlertDialog), matching: find.byType(Switch)));
      await tap(tester, find.text('保存'));
      expect(service.patches.last['appGroups'].single['enabled'], false);
      expect(find.text('软件分组 (0/1)'), findsOneWidget);

      await tap(tester, find.text('高级与系统设置'));
      expect(find.byType(FilterChip), findsNWidgets(4));
      expect(find.text('代理端口（HTTP / SOCKS5）'), findsOneWidget);
      expect(find.text('自动分配（允许局域网 · 建议固定端口方便热点设备连接）'), findsOneWidget);
      if (Platform.isWindows) {
        await tap(tester, find.text('系统代理'));
        expect(service.patches.last, {'connectionMode': 'system-proxy'});
        final lanChip = find.widgetWithText(FilterChip, '允许局域网');
        expect(tester.widget<FilterChip>(lanChip).selected, isTrue);
        await tap(tester, lanChip);
        expect(service.patches.last, {'connectionMode': 'system-proxy', 'allowLan': false});
        expect(tester.widget<FilterChip>(lanChip).selected, isFalse);
      }
      expect(tester.takeException(), isNull);
    }, variant: TargetPlatformVariant.only(TargetPlatform.windows));

    testWidgets('connected quick controls are read-only at ${size.width}px',
        (tester) async {
      await _pumpHome(
          tester,
          {
            'connectionMode': 'tun',
            'connected': true,
            'tunActive': true,
            'domesticWeb': true,
            'siteRoutes': [],
            'appGroups': [],
          },
          size: size);
      expect(find.text('断开连接后可切换模式或修改分流。'), findsOneWidget);
      if (Platform.isWindows) {
        expect(
            tester
                .widget<SegmentedButton<String>>(
                    find.byType(SegmentedButton<String>))
                .onSelectionChanged,
            isNull);
      }
      expect(find.byType(FilterChip), findsNothing);
      for (final label in ['允许局域网', '国内加速', 'WebRTC 防泄露', 'DNS 防泄露']) {
        final field = find.bySemanticsLabel(label);
        await tester.ensureVisible(field);
        await tester.pumpAndSettle();
        final semantics = tester.getSemantics(field);
        expect(semantics.value, label == '国内加速' ? '已开启' : '已关闭');
        expect(semantics.getSemanticsData().hasAction(SemanticsAction.tap),
            isFalse);
      }
      for (final label in ['网址分流 (0)', '软件分组 (0/0)']) {
        expect(
            tester
                .widget<OutlinedButton>(
                    find.widgetWithText(OutlinedButton, label))
                .onPressed,
            isNull);
      }
      expect(tester.takeException(), isNull);
    }, variant: TargetPlatformVariant.only(TargetPlatform.windows));
  }

  for (final (state, expected) in <(Map<String, dynamic>, String)>[
    (
      {'edition': 'rust-pure', 'kernel': 'smartvpn-engine', 'mihomoPath': ''},
      '纯 Rust 引擎 (smartvpn-engine)'
    ),
    (
      {'edition': 'rust-pure', 'kernel': 'clash-rs', 'mihomoPath': 'old.exe'},
      '纯 Rust 引擎 (clash-rs)'
    ),
    (
      {
        'mihomoPath': 'pure-rust-engine',
        'mihomoResolved': 'libsmartvpn_engine.so'
      },
      '纯 Rust 引擎 (smartvpn-engine)'
    ),
    ({'mihomoPath': '', 'mihomoResolved': 'bin/mihomo.exe'}, 'Mihomo 程序路径'),
  ]) {
    testWidgets('subscription kernel reflects $state', (tester) async {
      await _pumpHome(tester, state);
      await tap(tester, nav('订阅'));
      await tap(tester, find.text('内核与底层环境'));
      expect(find.text(expected), findsOneWidget);
      final field = find.widgetWithText(TextField, 'Mihomo 程序路径');
      if (expected == 'Mihomo 程序路径') {
        expect(tester.widget<TextField>(field).enabled, isTrue);
        expect(find.text('留空则使用 bin/mihomo.exe'), findsOneWidget);
      } else {
        expect(field, findsNothing);
      }
      expect(tester.takeException(), isNull);
    }, skip: Platform.isAndroid);
  }
}
