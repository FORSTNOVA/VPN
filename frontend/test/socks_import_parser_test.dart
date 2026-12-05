import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:smartvpn_windows/ui/socks_import_dialog.dart';

void main() {
  test('网页表格识别表头、忽略时间和状态、拼接国家和城市', () {
    final result = parseSocksProxies(
        '# export\r\n\r\nProxy Address\tPort\tUsername\tPassword\tLast Checked\tStatus\tCountry\tCity\r\n'
        '192.0.2.1\t6014\tu\tp\t2 minutes ago\tWorking\tGB United Kingdom\tLondon\r\n'
        '192.0.2.2  1080  u  p  Active  Online  Offline\n'
        'proxy.test\t1081\tu\tp');
    expect(result.errors, isEmpty);
    expect(result.proxies.map((p) => p.name),
        ['GB United Kingdom - London', '192.0.2.2:1080', 'proxy.test:1081']);
  });

  test('两种纯文本账密格式和 URI 双向编码', () {
    final result = parseSocksProxies('proxy.test:1:u%:p@:/?%+#节点 A\n'
        'u%:p@:/?%+@proxy.test:65535#节点 B\n'
        'socks://u%3A%40:p%23%20%2F@[2001:db8::1]:1080#%E8%8A%82%E7%82%B9');
    expect(result.errors, isEmpty);
    final nodes = result.proxies;
    expect(nodes.take(2).map((p) => p.password), everyElement('p@:/?%+'));
    expect(nodes.last.username, 'u:@');
    expect(nodes.last.password, 'p# /');
    expect(nodes.last.endpoint, '[2001:db8::1]:1080');
    expect(nodes.last.toUri(prefix: '[出口]'),
        'socks5://u%3A%40:p%23%20%2F@[2001:db8::1]:1080#%5B%E5%87%BA%E5%8F%A3%5D%20%E8%8A%82%E7%82%B9');
    for (final p in nodes) {
      final copy = parseSocksProxies(p.toUri()).proxies.single;
      expect([copy.username, copy.password, copy.name, copy.endpoint],
          [p.username, p.password, p.name, p.endpoint]);
    }
  });

  test('无认证端点和批次重名包括已有编号', () {
    final result = parseSocksProxies('example.test:1080#London\n'
        '192.0.2.1:1080#London #2\n[::1]:1#London\nsocks5://example.test:65535#London');
    expect(result.errors, isEmpty);
    expect(result.proxies.map((p) => p.name),
        ['London', 'London #2', 'London #3', 'London #4']);
    expect(result.proxies.first.toUri(), 'socks5://example.test:1080#London');
  });

  test('单边认证逐行报错并保留原文', () {
    const bad = [
      'user@host:80',
      'host:80:user',
      'host:80:user:',
      ':pass@host:80',
      'socks://user@host:1080',
      'host\t80\t\tpass',
      'host\t80\tuser\t'
    ];
    final result = parseSocksProxies(['# skip', ...bad, 'host:80'].join('\n'));
    expect(result.proxies.single.endpoint, 'host:80');
    expect(result.errors.map((e) => e.raw), bad);
    expect(result.errors.map((e) => e.lineNumber),
        List.generate(bad.length, (i) => i + 2));
    expect(result.errors.map((e) => e.reason),
        everyElement('SOCKS5 认证需要同时提供用户名和密码'));
  });

  test('非法地址、端口、格式和损坏的 URI 不得生成节点', () {
    for (final text in [
      'foo/bar:80',
      '-invalid.test:80',
      'a..b:80',
      '999.0.0.1:80',
      'host:+1',
      'host:0',
      'host:65536',
      'host:no',
      'http://host:1080',
      '任意乱码',
      'socks5://u:%GG@host:1080',
      'socks5://host:80#%FF',
      'socks5://host:80/path'
    ]) {
      final result = parseSocksProxies(text);
      expect(result.proxies, isEmpty, reason: text);
      expect(result.errors.single.reason, isNotEmpty);
    }
  });

  testWidgets('桌面剪贴板导入提交多行 URI 和默认订阅组', (tester) async {
    final messenger = tester.binding.defaultBinaryMessenger;
    messenger.setMockMethodCallHandler(SystemChannels.platform, (call) async {
      if (call.method == 'Clipboard.getData') {
        return {'text': 'one.test:1080:alice:secret\nbob:secret@two.test:1081'};
      }
      return null;
    });
    addTearDown(() =>
        messenger.setMockMethodCallHandler(SystemChannels.platform, null));
    SocksImportRequest? result;
    await tester.pumpWidget(MaterialApp(
        home: Builder(
            builder: (context) => Scaffold(
                body: TextButton(
                    onPressed: () async {
                      result = await showDialog<SocksImportRequest>(
                          context: context,
                          builder: (_) => const SocksImportDialog());
                    },
                    child: const Text('open'))))));
    await tester.tap(find.text('open'));
    await tester.pumpAndSettle();
    await tester.tap(find.text('粘贴剪贴板'));
    await tester.pumpAndSettle();
    expect(find.text('已识别 2 个节点 / 0 行无法识别'), findsOneWidget);
    await tester.tap(find.text('导入'));
    await tester.pumpAndSettle();
    expect(result!.count, 2);
    expect(result!.label, '静态出口 IP');
    expect(result!.source.split('\n'), [
      'socks5://alice:secret@one.test:1080#one.test%3A1080',
      'socks5://bob:secret@two.test:1081#two.test%3A1081',
    ]);
  });

  testWidgets('窄屏批量预览阻止部分导入，切换表单返回完整订阅', (tester) async {
    tester.view.physicalSize = const Size(360, 740);
    tester.view.devicePixelRatio = 1;
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);
    SocksImportRequest? submitted;
    await tester.pumpWidget(MaterialApp(
        home: Builder(
            builder: (context) => Scaffold(
                body: TextButton(
                    onPressed: () async {
                      submitted = await showDialog<SocksImportRequest>(
                          context: context,
                          builder: (_) => const SocksImportDialog());
                    },
                    child: const Text('open'))))));
    await tester.tap(find.text('open'));
    await tester.pumpAndSettle();
    await tester.enterText(find.byType(TextField).first, 'host:1080\nbad line');
    await tester.pump();
    expect(find.text('已识别 1 个节点 / 1 行无法识别'), findsOneWidget);
    expect(tester.widget<FilledButton>(find.byType(FilledButton)).onPressed,
        isNull);
    await tester.tap(find.text('单条表单'));
    await tester.pumpAndSettle();
    for (final (index, value)
        in ['proxy.test', '1080', 'u:x', 'p#@', '伦敦', '住宅', '[出口]'].indexed) {
      final field = find.byType(TextFormField).at(index);
      await tester.ensureVisible(field);
      await tester.enterText(field, value);
    }
    await tester.tap(find.text('导入'));
    await tester.pumpAndSettle();
    expect(submitted!.count, 1);
    expect(submitted!.label, '住宅');
    final node = parseSocksProxies(submitted!.source).proxies.single;
    expect(
        [node.name, node.username, node.password], ['[出口] 伦敦', 'u:x', 'p#@']);
  });
}
