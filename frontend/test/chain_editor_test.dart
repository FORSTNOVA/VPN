import 'dart:async';
import 'package:flutter/services.dart';
import 'package:smartvpn_windows/tokens.dart';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:smartvpn_windows/ui/chain_editor.dart';

import 'package:smartvpn_windows/ui/probe_book.dart';
import 'package:smartvpn_windows/ui/platform_check.dart';
import 'package:smartvpn_windows/ui/hop_trace.dart';

void main() {
  Future<void> openProfile(WidgetTester tester,
      {required Future<void> Function(String, List<String>,
              Map<String, List<String>>, Map<String, String>)
          save}) async {
    await tester.binding.setSurfaceSize(const Size(390, 844));
    addTearDown(() => tester.binding.setSurfaceSize(null));
    await tester.pumpWidget(MaterialApp(
      theme: Tokens.theme(),
      home: Scaffold(
          body: Builder(
              builder: (context) => TextButton(
                    onPressed: () =>
                        Navigator.of(context).push<bool>(MaterialPageRoute(
                      builder: (_) => ChainEditor(
                        available: const ['入口节点', '出口节点', '备选节点'],
                        initialName: '日常',
                        initialHops: const ['入口节点', '出口节点'],
                        initialBackups: const {
                          '出口节点': ['备选节点']
                        },
                        initialSessions: const {'出口节点': 'keepalive'},
                        sessionTypes: const {'出口节点': 'hysteria2'},
                        book: ProbeBook(
                            (_) => throw StateError('unexpected probe')),
                        speeds: SpeedBook((_, __) =>
                            throw StateError('unexpected speed test')),
                        save: save,
                      ),
                    )),
                    child: const Text('打开代理链'),
                  ))),
    ));
    await tester.tap(find.text('打开代理链'));
    await tester.pumpAndSettle();
  }

  testWidgets(
      'Back protects a changed session and an exact undo exits without prompting',
      (tester) async {
    await openProfile(tester,
        save: (_, __, ___, ____) async => fail('unexpected save'));
    final toggle = find.widgetWithText(SwitchListTile, 'QUIC 长连接保活');
    expect(tester.widget<SwitchListTile>(toggle).value, isTrue);
    await tester.tap(toggle);
    await tester.pumpAndSettle();
    await tester.binding.handlePopRoute();
    await tester.pumpAndSettle();
    expect(find.text('放弃未保存的改动？'), findsOneWidget);
    await tester.tap(find.text('继续编辑'));
    await tester.pumpAndSettle();
    expect(tester.widget<SwitchListTile>(toggle).value, isFalse);
    await tester.tap(toggle);
    await tester.pumpAndSettle();
    expect(find.text('未保存'), findsNothing);
    await tester.tap(find.byTooltip('取消并返回'));
    await tester.pumpAndSettle();
    expect(find.text('打开代理链'), findsOneWidget);
    expect(tester.takeException(), isNull);
  }, variant: TargetPlatformVariant.only(TargetPlatform.android));

  testWidgets(
      'Ctrl+S serializes the reordered draft and blocks duplicate saves and back',
      (tester) async {
    final pending = Completer<void>();
    var saves = 0;
    await openProfile(tester, save: (name, hops, backups, sessions) async {
      saves++;
      expect(name, '日常');
      expect(hops, ['出口节点', '入口节点']);
      expect(backups, {
        '出口节点': ['备选节点']
      });
      expect(sessions, {'出口节点': 'keepalive'});
      await pending.future;
    });
    await tester.tap(find.byTooltip('下移').first);
    await tester.pumpAndSettle();
    expect(find.text('未保存'), findsOneWidget);
    await tester.sendKeyDownEvent(LogicalKeyboardKey.controlLeft);
    await tester.sendKeyEvent(LogicalKeyboardKey.keyS);
    await tester.pump();
    await tester.sendKeyEvent(LogicalKeyboardKey.keyS);
    await tester.sendKeyUpEvent(LogicalKeyboardKey.controlLeft);
    await tester.binding.handlePopRoute();
    await tester.pumpAndSettle();
    expect(find.text('保存中'), findsOneWidget);
    expect(saves, 1);
    pending.complete();
    await tester.pumpAndSettle();
    expect(find.text('打开代理链'), findsOneWidget);
    expect(tester.takeException(), isNull);
  }, variant: TargetPlatformVariant.only(TargetPlatform.windows));

  testWidgets(
      'failed save keeps draft visible and explicit discard leaves it unsaved',
      (tester) async {
    await openProfile(tester,
        save: (_, __, ___, ____) async => throw Exception('名称已被使用'));
    await tester.enterText(find.byType(TextField), '副本');
    await tester.pumpAndSettle();
    await tester.tap(find.text('保存'));
    await tester.pumpAndSettle();
    expect(find.textContaining('名称已被使用').hitTestable(), findsOneWidget);
    expect(find.text('副本'), findsOneWidget);
    await tester.tap(find.byTooltip('取消并返回'));
    await tester.pumpAndSettle();
    await tester.tap(find.text('放弃改动'));
    await tester.pumpAndSettle();
    expect(find.text('打开代理链'), findsOneWidget);
    expect(tester.takeException(), isNull);
  });
  testWidgets(
      'seven platform results scroll on a phone and API keys have a distinct status',
      (tester) async {
    await tester.binding.setSurfaceSize(const Size(360, 640));
    addTearDown(() => tester.binding.setSurfaceSize(null));
    const names = ['ChatGPT', 'Netflix', 'YouTube', 'Claude', 'Gemini', 'Disney+', 'OpenAI API'];
    await tester.pumpWidget(MaterialApp(home: Scaffold(body: PlatformCheckButton(
      hops: const ['entry', 'exit'],
      request: (_) async => {'results': [
        for (final name in names)
          {'platform': name, 'status': name == 'OpenAI API' ? 'auth_required' : 'reachable',
           'detail': '已收到平台公开端点响应，详情由平台回复给出。'}
      ]},
    ))));
    await tester.tap(find.text('平台可用性检测'));
    await tester.pumpAndSettle();
    final viewport = find.byType(SingleChildScrollView).first;
    for (final name in names) {
      final row = find.textContaining('$name ·');
      expect(row, findsOneWidget);
      await tester.ensureVisible(row);
      await tester.pumpAndSettle();
      expect(tester.getRect(viewport).contains(tester.getCenter(row)), isTrue);
    }
    expect(find.textContaining('OpenAI API · 接口可达 · 需要密钥'), findsOneWidget);
    await tester.tap(find.text('关闭'));
    await tester.pumpAndSettle();
    expect(find.byType(AlertDialog), findsNothing);
    expect(tester.takeException(), isNull);
  });

  testWidgets('single-node platform check reports transport failure in the dialog', (tester) async {
    await tester.pumpWidget(MaterialApp(home: Scaffold(body: PlatformCheckButton(
      hops: const ['only'],
      request: (body) async {
        expect(body, {'hops':['only'], 'backups':{}, 'sessions':{}});
        throw StateError('offline');
      },
    ))));
    await tester.tap(find.text('平台可用性检测'));
    await tester.pumpAndSettle();
    expect(find.textContaining('offline'), findsOneWidget);
    expect(tester.takeException(), isNull);
  });

  testWidgets('platform check uses reordered draft with candidate sessions', (tester) async {
    await tester.binding.setSurfaceSize(const Size(360, 640));
    addTearDown(() => tester.binding.setSurfaceSize(null));
    Map<String,dynamic>? sent;
    await tester.pumpWidget(MaterialApp(home: ChainEditor(
      available: const ['A','B','C'], initialHops: const ['A','B'], initialName: 'draft',
      initialBackups: const {'A':['C']}, initialSessions: const {'C':'mux'},
      checkPlatforms: (body) async {
        sent = body;
        return {'results':[{'platform':'Netflix','status':'challenge','detail':'需要完成验证'}]};
      },
      book: ProbeBook((_) => throw StateError('unexpected probe')),
      speeds: SpeedBook((_,__) => throw StateError('unexpected speed test')),
      save: (_,__,___,____) async { fail('must not save the draft'); },
    )));
    final down = find.byTooltip('下移').first;
    await tester.ensureVisible(down);
    await tester.tap(down);
    await tester.pumpAndSettle();
    // Reordering can put the header above the viewport.
    final check = find.text('平台可用性检测', skipOffstage: false);
    await tester.ensureVisible(check);
    await tester.pumpAndSettle();
    expect(check.hitTestable(), findsOneWidget);
    await tester.tap(check);
    await tester.pumpAndSettle();
    expect(sent, {'hops':['B','A'], 'backups':{'A':['C']}, 'sessions':{'C':'mux'}});
    expect(find.text('B → A'), findsOneWidget);
    expect(find.text('Netflix · 需要验证\n需要完成验证'), findsOneWidget);
  });

  testWidgets('two hops can swap and save on a phone', (tester) async {
    await tester.binding.setSurfaceSize(const Size(360, 640));
    addTearDown(() => tester.binding.setSurfaceSize(null));
    List<String>? saved;
    await tester.pumpWidget(MaterialApp(home: ChainEditor(
      available: const ['A', 'B'], initialHops: const ['A', 'B'], initialName: 'chain',
      speeds: SpeedBook((_, __) => throw StateError('unexpected speed test')),
      book: ProbeBook((_) => throw StateError('unexpected probe')),
      save: (_, hops, backups, sessions) async { saved = hops; },
    )));
    final down = find.byTooltip('下移').first;
    await tester.ensureVisible(down);
    await tester.tap(down);
    await tester.pumpAndSettle();
    await tester.ensureVisible(find.text('保存'));
    await tester.tap(find.text('保存'));
    await tester.pumpAndSettle();
    expect(saved, ['B', 'A']);
  });

  testWidgets('stage trace pins the successful prefix, forwards draft sessions and stops on failure', (tester) async {
    final calls = <Map<String,dynamic>>[];
    await tester.pumpWidget(MaterialApp(home: HopTrace(hops: const ['A','B','C'],
      backups: const {'A':['A2']}, sessions: const {'A2':'keepalive','B':'mux'},
      request: (body) async {
        calls.add(body);
        final success = {'name':'A2','ms':12,'phase':'HY2 认证应答'};
        return calls.length == 1
          ? {'selected':success,'candidates':[{'name':'A','error':'timeout'},success]}
          : {'selected':null,'candidates':[{'name':'B','error':'Yamux 无应答'}]};
      })));
    await tester.pumpAndSettle();
    expect(calls, [
      {'prefix':[], 'candidates':['A','A2'], 'sessions':{'A2':'keepalive'}},
      {'prefix':['A2'], 'candidates':['B'], 'sessions':{'A2':'keepalive','B':'mux'}},
    ]);
    expect(find.textContaining('第 2 跳 · A2 → B'), findsOneWidget);
    expect(find.textContaining('Yamux 无应答'), findsOneWidget);
    expect(find.text('未测 · 前置路径失败'), findsOneWidget);
  });
  testWidgets('chain bandwidth measures the edited path at phone width',
      (tester) async {
    await tester.binding.setSurfaceSize(const Size(411, 1000));
    addTearDown(() => tester.binding.setSurfaceSize(null));
    final response = Completer<Map<String, dynamic>>();
    final speeds = SpeedBook((hops, backups) {
      expect(hops, ['entry', 'exit']);
      expect(backups, {
        'exit': ['spare']
      });
      return response.future;
    });
    await tester.pumpWidget(MaterialApp(
        home: ChainEditor(
      available: const ['entry', 'exit', 'spare'],
      initialHops: const ['entry', 'exit'],
      initialName: 'chain',
      initialBackups: const {
        'exit': ['spare']
      },
      book: ProbeBook((_) => throw StateError('unexpected latency test')),
      speeds: speeds,
      save: (_, __, ___, ____) async {},
    )));
    final button = find.text('测带宽');
    await tester.ensureVisible(button);
    await tester.tap(button);
    await tester.pump();
    expect(find.text('测速中'), findsOneWidget);
    response.complete({
      'target': 'Cloudflare',
      'downBytes': 125000,
      'downMs': 1000,
      'downMbps': 1.0
    });
    await tester.pumpAndSettle();
    expect(find.text('1.0 Mbps'), findsOneWidget);
    expect(find.byTooltip('Cloudflare · 125000 字节 · 1000 ms'), findsOneWidget);
    expect(speeds.label(speeds.key(['entry', 'exit'], {})), isNull);
    expect(tester.takeException(), isNull);
  });
  testWidgets('test candidate through entry before selecting and saving',
      (tester) async {
    List<String>? tested, saved;
    await tester.pumpWidget(MaterialApp(
        home: ChainEditor(
            available: const ['entry', 'exit'],
            initialHops: const ['entry'],
            initialName: 'test',
            speeds:
                SpeedBook((_, __) => throw StateError('unexpected speed test')),
            book: ProbeBook((prefix) async {
              tested = prefix;
              return {
                'hops': prefix,
                'delay': 123,
                'warmDelay': 31,
                'measured': 0
              };
            }),
            save: (name, hops, backups, sessions) async {
              saved = hops;
            })));
    await tester.tap(find.text('追加下一跳节点'));
    await tester.pumpAndSettle();
    await tester.tap(find.text('测此路径').last);
    await tester.pumpAndSettle();
    expect(tested, ['entry', 'exit']);
    expect(find.text('测此路径 · 首次 123 ms · 连接后 31 ms'), findsOneWidget);
    await tester.tap(find.text('exit'));
    await tester.pumpAndSettle();
    await tester.tap(find.text('保存'));
    await tester.pumpAndSettle();
    expect(saved, ['entry', 'exit']);
  });
  testWidgets('backup stays with its hop when reordered and saved',
      (tester) async {
    await tester.binding.setSurfaceSize(const Size(1000, 1200));
    addTearDown(() => tester.binding.setSurfaceSize(null));
    Map<String, List<String>>? stored;
    List<String>? order;
    await tester.pumpWidget(MaterialApp(
        home: ChainEditor(
      available: const ['entry', 'exit', 'spare'],
      initialHops: const ['entry', 'exit'],
      initialName: 'chain',
      initialBackups: const {},
      speeds: SpeedBook((_, __) => throw StateError('unexpected speed test')),
      book: ProbeBook((_) => throw StateError('unexpected probe')),
      save: (_, hops, backups, sessions) async {
        order = hops;
        stored = backups;
      },
    )));
    await tester.tap(find.text('添加候选节点（自动选优）').first);
    await tester.pumpAndSettle();
    await tester.tap(find.text('spare'));
    await tester.pumpAndSettle();
    await tester.tap(find.byTooltip('下移').first);
    await tester.pumpAndSettle();
    await tester.tap(find.text('保存'));
    await tester.pumpAndSettle();
    expect(order, ['exit', 'entry']);
    expect(stored, {
      'entry': ['spare']
    });
  });

  Future<void> openPicker(WidgetTester tester, {double width = 960}) async {
    await tester.binding.setSurfaceSize(Size(width, 900));
    addTearDown(() => tester.binding.setSurfaceSize(null));
    await tester.pumpWidget(MaterialApp(
        home: ChainEditor(
      available: const [
        'entry',
        'manual',
        'plain',
        '[West] Tokyo',
        'Osaka',
        'Kyoto'
      ],
      initialHops: const ['entry'],
      initialName: 'chain',
      nodeGroups: const {
        'manual': '手动节点',
        '[West] Tokyo': ' ',
        'Osaka': 'East',
        'Kyoto': 'East'
      },
      speeds: SpeedBook((_, __) => throw StateError('unexpected speed test')),
      book: ProbeBook((_) => throw StateError('Unexpected probe')),
      save: (_, __, ___, ____) async {},
    )));
    await tester.tap(find.text('追加下一跳节点'));
    await tester.pumpAndSettle();
  }

  Future<void> search(WidgetTester tester, String text) async {
    await tester.enterText(find.widgetWithText(TextField, '搜索节点名或订阅分组'), text);
    await tester.pumpAndSettle();
  }

  testWidgets('search matches node and source names and updates chip counts',
      (tester) async {
    await openPicker(tester);
    final chips = tester.widgetList<ChoiceChip>(find.byType(ChoiceChip));
    expect(chips.map((chip) => (chip.label as Text).data),
        ['全部 (5)', '[West] (1)', 'East (2)', '默认源 (1)', '手动节点 (1)']);
    await search(tester, ' oSa ');
    expect(find.text('Osaka'), findsOneWidget);
    expect(find.text('Kyoto'), findsNothing);
    expect(find.text('East (1)'), findsOneWidget);
    await search(tester, ' eAST ');
    expect(find.text('Kyoto'), findsOneWidget);
    expect(find.text('全部 (2)'), findsOneWidget);
    await tester.tap(find.byTooltip('清除搜索'));
    await tester.pumpAndSettle();
    expect(find.text('全部 (5)'), findsOneWidget);
  });

  testWidgets('group filter persists at zero matches and can be reset',
      (tester) async {
    await openPicker(tester);
    await tester.tap(find.text('East (2)'));
    await tester.pumpAndSettle();
    expect(find.text('Osaka'), findsOneWidget);
    expect(find.text('[West] Tokyo'), findsNothing);
    await search(tester, 'tokyo');
    expect(find.text('未找到匹配的节点'), findsOneWidget);
    expect(
        tester
            .widget<ChoiceChip>(find.widgetWithText(ChoiceChip, 'East (0)'))
            .selected,
        isTrue);
    await tester.tap(find.text('全部 (1)'));
    await tester.pumpAndSettle();
    expect(find.text('[West] Tokyo'), findsOneWidget);
    await tester.tap(find.text('East (0)'));
    await tester.pumpAndSettle();
    await tester.tap(find.text('清除筛选'));
    await tester.pumpAndSettle();
    expect(
        tester
            .widget<ChoiceChip>(find.widgetWithText(ChoiceChip, '全部 (5)'))
            .selected,
        isTrue);
    expect(find.text('Osaka'), findsOneWidget);
  });

  testWidgets('search reveals collapsed groups and clearing restores collapse',
      (tester) async {
    await openPicker(tester);
    await tester.tap(find.text('[West]'));
    await tester.pumpAndSettle();
    expect(find.text('[West] Tokyo'), findsNothing);
    await search(tester, 'TOKYO');
    expect(find.text('[West] Tokyo'), findsOneWidget);
    await tester.tap(find.byTooltip('清除搜索'));
    await tester.pumpAndSettle();
    expect(find.text('[West] Tokyo'), findsNothing);
    await tester.tap(find.text('[West]'));
    await tester.pumpAndSettle();
    expect(find.text('[West] Tokyo'), findsOneWidget);
  });

  for (final width in [360.0, 960.0]) {
    testWidgets('group chips and probe actions fit at width $width',
        (tester) async {
      await openPicker(tester, width: width);
      final manual = find.text('手动节点 (1)');
      await tester.ensureVisible(manual);
      await tester.tap(manual);
      await tester.pumpAndSettle();
      final node = find.widgetWithText(ListTile, 'manual');
      expect(
          find.descendant(of: node, matching: find.text('测单节点')).hitTestable(),
          findsOneWidget);
      expect(
          find.descendant(of: node, matching: find.text('测此路径')).hitTestable(),
          findsOneWidget);
      expect(tester.takeException(), isNull);
    });
  }
}
