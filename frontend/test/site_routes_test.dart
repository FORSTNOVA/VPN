import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:smartvpn_windows/ui/site_routes_dialog.dart';

import 'package:smartvpn_windows/ui/probe_book.dart';

void main() {
  final probes = ProbeBook((hops) async => {'delay': 17, 'warmDelay': 8, 'measured': 1, 'hops': hops});
  final speeds = SpeedBook((_, __) async => {'downMbps': 12.5, 'downBytes': 100, 'downMs': 1, 'target': 'fixture'});
  test('keeps the requested host and drops path and query', () {
    expect(
      siteHost('https://WWW.Example.org:8443/a/b?token=test#foo'),
      'www.example.org',
    );
    expect(siteHost('example.org/path'), 'example.org');
    expect(siteHost('http://[::1]:8080/'), '::1');
    expect(
      () => siteHost('https://user:password@example.org'),
      throwsFormatException,
    );
    expect(() => siteHost('https://example.org,REJECT'), throwsFormatException);
  });

  testWidgets('pastes a page URL and saves a proxy rule for its domain',
      (tester) async {
    List<Map<String, dynamic>>? saved;
    await tester.pumpWidget(MaterialApp(
        home: Scaffold(
            body: Builder(
      builder: (context) => TextButton(
          onPressed: () async {
            saved = await editSiteRoutes(context, [], [], probes, speeds);
          },
          child: const Text('打开')),
    ))));
    await tester.tap(find.text('打开'));
    await tester.pumpAndSettle();
    await tester.enterText(
        find.byType(TextField), 'https://www.example.org/watch?v=123');
    await tester.pumpAndSettle();
    await tester.tap(find.text('走代理'));
    await tester.pumpAndSettle();
    await tester.tap(find.text('添加或更新'));
    await tester.pumpAndSettle();
    expect(find.text('www.example.org'), findsOneWidget);
    await tester.tap(find.text('保存'));
    await tester.pumpAndSettle();
    expect(saved, [
      {'host': 'www.example.org', 'action': 'proxy', 'includeSubdomains': true}
    ]);
  });

  testWidgets('saves an automatic policy with both selected nodes', (tester) async {
    List<Map<String, dynamic>>? saved;
    await tester.pumpWidget(MaterialApp(home: Builder(builder: (context) => TextButton(
        onPressed: () async { saved = await editSiteRoutes(context, [], ['A', 'B'], probes, speeds); },
        child: const Text('打开')))));
    Future<void> tap(String label) async {
      await tester.tap(find.text(label).last);
      await tester.pumpAndSettle();
    }
    await tap('打开');
    await tester.enterText(find.byType(TextField), 'news.example.org');
    await tap('策略组');
    await tap('选择策略节点（已选 0）');
    await tap('测延迟');
    await tap('测带宽');
    expect(probes.label(['B']), contains('17 ms'));
    expect(speeds.label(speeds.key(['B'], {})), '12.5 Mbps');
    expect(find.textContaining('17 ms'), findsOneWidget);
    expect(find.text('12.5 Mbps'), findsOneWidget);
    expect(tester.widgetList<CheckboxListTile>(find.byType(CheckboxListTile)).where((w) => w.title is Text && ['A','B'].contains((w.title as Text).data)).every((w) => w.value == false), isTrue);
    await tap('A');
    await tap('B');
    await tap('确定');
    await tap('添加或更新');
    await tap('保存');
    expect(saved!.single['targetNodes'], ['A', 'B']);
    expect(saved!.single['action'], 'policy');
  });

  testWidgets('edits a saved host in place and rejects a duplicate',
      (tester) async {
    final original = [
      {
        'host': 'www.crccmall.com',
        'action': 'proxy',
        'includeSubdomains': false
      },
      {'host': 'other.example', 'action': 'direct', 'includeSubdomains': false},
    ];
    List<Map<String, dynamic>>? saved;
    await tester.pumpWidget(MaterialApp(
        home: Builder(
      builder: (context) => TextButton(
        onPressed: () async {
          saved = await editSiteRoutes(context, original, [], probes, speeds);
        },
        child: const Text('打开'),
      ),
    )));
    await tester.tap(find.text('打开'));
    await tester.pumpAndSettle();
    await tester.tap(find.byTooltip('修改规则').first);
    await tester.pumpAndSettle();
    expect(tester.widget<TextField>(find.byType(TextField)).controller!.text,
        'www.crccmall.com');
    await tester.enterText(find.byType(TextField), 'other.example');
    await tester.tap(find.text('保存'));
    await tester.pumpAndSettle();
    expect(find.text('这个域名已有规则，请修改对应的规则'), findsOneWidget);
    await tester.enterText(find.byType(TextField), 'https://crccmall.com/');
    await tester.tap(find.text('直连'));
    await tester.tap(find.text('包含子域名'));
    await tester.tap(find.text('保存'));
    await tester.pumpAndSettle();
    expect(saved, [
      {'host': 'crccmall.com', 'action': 'direct', 'includeSubdomains': true},
      original.last,
    ]);
    expect(original.first['host'], 'www.crccmall.com');
  });
}
