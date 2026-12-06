import 'dart:convert';
import 'dart:io';
import 'package:crypto/crypto.dart';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:smartvpn_windows/cfnext.dart';
import 'package:smartvpn_windows/cfnext_pages.dart';
import 'package:smartvpn_windows/cfnext_web.dart';
import 'package:smartvpn_windows/ui/cdn_dialog.dart';
import 'package:smartvpn_windows/ui/cfnext_dialog.dart';

class _RealHttp extends HttpOverrides {}

void main() {
  test('full panel keeps native ingress probes behind its tab session', () async {
    const html = '''
var APIPATH = "/instance";
fetch(APIPATH + '/api/' + p, opts)
本地（浏览器）→ 目标 IP
function pingIp(ip, port, timeout){ return {ok: true, latency: 0}; }
function localTest(){ return pingIp(ip, port, timeout); }
''';
    final panel = await CfPanel.login('https://panel.example/admin', 'test',
        send: (method, uri, headers, bytes) async {
      if (method == 'POST') {
        return CfResponse(200, utf8.encode('{"ok":true}'), [Cookie('luma_auth', 'test')]);
      }
      return CfResponse(200, utf8.encode(html), []);
    });
    var count = 0;
    final web = await PanelWeb.start(panel, ingressProbe: (ip, port) async {
      expect(ip, '104.16.1.1');
      expect(port, 443);
      count++;
      return {'ok': true, 'latency': 37};
    });
    final client = _RealHttp().createHttpClient(null)..findProxy = (_) => 'DIRECT';
    addTearDown(() async {
      client.close(force: true);
      await web.close();
    });
    Future<(int, String)> fetch(String path, {bool authenticated = true}) async {
      final request = await client.getUrl(web.url.resolve(path));
      if (authenticated) request.headers.set('X-SmartVPN-Tab', web.url.fragment);
      final response = await request.close();
      return (response.statusCode, await response.transform(utf8.decoder).join());
    }
    const path = '/_smartvpn/ingress?ip=104.16.1.1&port=443';
    expect((await fetch(path, authenticated: false)).$1, 403);
    expect((await fetch('/_smartvpn/ingress?ip=104.16.1.1')).$1, 400);
    expect(await fetch(path), (200, '{"ok":true,"latency":37}'));
    final (status, dashboard) = await fetch('/_smartvpn/dashboard');
    expect(status, 200);
    expect(dashboard, contains('SmartVPN 本机 → CDN 入口（TCP）'));
    expect(dashboard, contains("fetch('/_smartvpn/ingress?'"));
    expect(dashboard, isNot(contains('latency: 0')));
    expect(count, 1);
  });

  testWidgets('从独立 Pages 部署直接登录并启动优选', (tester) async {
    final account = 'b' * 32;
    const newPassword = 'test-password', domain = 'fresh-project.pages.dev';
    const node =
        'vless://example@fresh-project.pages.dev:443?type=ws&security=tls';
    CfResponse reply(Object obj, {int status = 200}) =>
        CfResponse(status, utf8.encode(jsonEncode(obj)), []);
    final actions = <String>[];
    String? saved;
    int loginReads = 0, loginPosts = 0, measurements = 0;
    final workspace = PanelWorkspace((edit) async {
      if (edit != null) saved = edit['address'] as String;
      return {
        'panels': [if (saved != null) saved]
      };
    }, (uri, ipv6, addresses, downloadLimit) async {
      expect(uri, node);
      measurements++;
      return {
        'dnsErrors': <String, String>{},
        'candidateTotal': 0,
        'candidateConnected': 0,
        'latencyOnly': [],
        'candidateDownloads': 0,
        'rows': [],
        'errors': [],
        'port': 443
      };
    }, cloudRequest: (m, u, h, b) async {
      expect(u.host, 'api.cloudflare.com');
      expect(h['Authorization'], 'Bearer fixture-token');
      final path = u.path.replaceFirst('/client/v4/accounts/$account/', '');
      actions.add('$m $path');
      if (path == 'storage/kv/namespaces') {
        return reply({
          'success': true,
          'result': m == 'POST' ? {'id': 'new-kv'} : []
        });
      }
      if (path == 'pages/projects') {
        final data = jsonDecode(utf8.decode(b)) as Json;
        for (final env in ['production', 'preview']) {
          final cfg = data['deployment_configs'][env];
          expect(cfg['kv_namespaces'], {
            'K': {'namespace_id': 'new-kv'}
          });
          expect(cfg['env_vars']['ADMIN'],
              {'type': 'secret_text', 'value': newPassword});
          expect(cfg['env_vars']['L']['value'], 'admin');
          expect(cfg['services'], isNull);
        }
        return reply({
          'success': true,
          'result': {...data, 'subdomain': domain}
        });
      }
      if (path.endsWith('/deployments')) {
        final form = utf8.decode(b);
        expect(form, contains('filename="_worker.bundle"'));
        const marker = 'Content-Type: application/javascript+module\r\n\r\n';
        final start = form.indexOf(marker) + marker.length;
        final end = form.indexOf('\r\n--module-', start);
        expect(
            sha256.convert(utf8.encode(form.substring(start, end))).toString(),
            sha256.convert(cfNextDeploymentSource(
              File(PanelPages.asset).readAsBytesSync(),
            )).toString());
        expect(form, contains('e.optimizer.subIncludeDefault!==true){u.preferredDomains=""}'));
        expect(form, isNot(contains(PanelPages.script)));
        expect(form, isNot(contains('fixture-token')));
        return reply({
          'success': true,
          'result': {'id': 'deployment'}
        });
      }
      if (path.endsWith('/deployments/deployment')) {
        return reply({
          'success': true,
          'result': {
            'latest_stage': {'name': 'deploy', 'status': 'success'}
          }
        });
      }
      expect(path, matches(RegExp(r'^pages/projects/cfnext-[0-9a-f]{24}$')));
      return reply({'success': false, 'errors': []}, status: 404);
    }, panelRequest: (m, u, h, b) async {
      expect(u.host, domain);
      expect(h.containsKey('Authorization'), false);
      if (u.path == '/admin' && m == 'POST') {
        loginPosts++;
        expect(Uri.splitQueryString(utf8.decode(b))['password'], newPassword);
        if (loginPosts == 1) return CfResponse(522, [], []);
        return CfResponse(
            200, utf8.encode('{"ok":true}'), [Cookie('luma_auth', 'session')]);
      }
      if (u.path == '/admin') {
        if (!h.containsKey('Cookie')) {
          loginReads++;
          if (loginReads == 1) return CfResponse(522, [], []);
        }
        return CfResponse(
            200,
            utf8.encode(h.containsKey('Cookie')
                ? 'var APIPATH = "/instance";'
                : '<input type="password">'),
            []);
      }
      expect(h['Cookie'], 'luma_auth=session');
      if (u.path.endsWith('/sub')) return reply({'ok': true, 'body': node});
      expect(u.path, '/instance/api/config');
      return reply({
        'ok': true,
        'data': {
          'version': '3.1.8',
          'path': 'instance',
          'mode': '',
          'preferredIPs': []
        }
      });
    });
    await tester
        .pumpWidget(MaterialApp(home: CfNextDialog(workspace: workspace)));
    await tester.pumpAndSettle();
    await tester.tap(find.text('一键部署 Pages'));
    await tester.pumpAndSettle();
    for (final pair in {
      'Cloudflare 账户 ID': account,
      'Cloudflare API 令牌': 'fixture-token',
      '新面板密码（至少 8 位）': newPassword
    }.entries) {
      final f = find.widgetWithText(TextField, pair.key);
      await tester.ensureVisible(f);
      await tester.enterText(f, pair.value);
    }
    await tester.tap(find.text('部署并打开面板'));
    await tester.pump();
    await tester.pump(const Duration(seconds: 2));
    await tester.pump(const Duration(seconds: 2));
    await tester.pumpAndSettle();
    expect(loginPosts, 2,
        reason:
            '$actions · ${tester.widgetList<SelectableText>(find.byType(SelectableText)).map((w) => w.data)}');
    expect(saved, 'https://$domain/admin');
    expect(loginReads, 3);
    expect(actions, hasLength(6));
    await tester.ensureVisible(find.text('开始入口优选'));
    await tester.tap(find.text('开始入口优选'));
    await tester.pumpAndSettle();
    expect(measurements, 1);
  });

  testWidgets(
      'a freshly deployed panel exposes dashboard, subscription and local optimization',
      (tester) async {
    const node = 'vless://example@panel.example:443?security=tls&type=ws';
    final cfg = <String, dynamic>{
      'version': '3.1.8',
      'mode': '',
      'subUrl': '/FreshPanel/sub/',
      'path': '/instance',
      'uuid': 'fixture',
      'preferredIPs': <Json>[],
      'src': <String, dynamic>{},
      'optimizer': <String, dynamic>{},
    };
    CfResponse json(Json v) => CfResponse(200, utf8.encode(jsonEncode(v)), []);
    final panel =
        await CfPanel.login('https://panel.example:8443/admin', 'test',
            send: (method, uri, headers, bytes) async {
      if (uri.path == '/admin') {
        if (method == 'POST') {
          return CfResponse(
              200, utf8.encode('{"ok":true}'), [Cookie('luma_auth', 'test')]);
        }
        return CfResponse(200, utf8.encode('var APIPATH = "/instance";'), []);
      }
      if (uri.path == '/FreshPanel/sub/plain') {
        expect(headers.containsKey('Cookie'), false);
        return CfResponse(
            200,
            utf8.encode('vless://example@104.16.0.1:443?security=tls&type=ws'),
            []);
      }
      expect(headers['Cookie'], 'luma_auth=test');
      if (uri.path == '/instance/api/sub') {
        expect(uri.queryParameters, {'fmt': 'plain'});
        return json({
          'ok': true,
          'body': [
            'ss://unused',
            node,
            'vless://example@104.16.0.1:443?security=tls&type=ws&sni=panel.example&host=panel.example',
            'vless://example@ingress.example:443?security=tls&type=ws&sni=panel.example&host=panel.example',
            'vless://example@104.16.0.2:443?security=tls&type=ws&sni=other.example&host=other.example'
          ].join('\n')
        });
      }
      expect(uri.path, '/instance/api/config');
      if (method == 'POST') cfg.addAll(jsonDecode(utf8.decode(bytes)) as Json);
      return json({'ok': true, 'data': cfg});
    });
    expect(panel.subscription({'uuid': 'fixture'}, 'singbox').toString(),
        'https://panel.example:8443/fixture/sub/singbox');
    expect(
        panel.subscription({'path': '/workerpath', 'uuid': 'fixture'}, '').path,
        '/workerpath/sub');
    expect(panel.subscription({}, '').path, '/instance/sub');
    final panels = PanelWorkspace(
        (_) async => {
              'panels': [panel.loginUrl.toString()]
            }, (uri, ipv6, addresses, downloadLimit) async {
      expect(uri, node);
      expect(ipv6, false);
      expect(downloadLimit, 0);
      expect(addresses, ['panel.example', '104.16.0.1', 'ingress.example']);
      return {
        'dnsErrors': {'bad.example': 'lookup failed'},
        'candidateTotal': 2,
        'candidateConnected': 1,
        'latencyOnly': [],
        'candidateDownloads': 1,
        'rows': [
          {'ip': null, 'ms': 30, 'mbps': 2.1},
          {'ip': '104.16.0.1', 'ms': 22, 'mbps': 8, 'domainOnly': true},
        ],
        'errors': [
          {'ip': '104.16.0.2', 'error': 'timeout'}
        ],
        'port': 443
      };
    })
      ..active = panel.loginUrl;
    panels.sessions[panel.loginUrl] = panel;
    final channel = MethodChannel(
        Platform.isWindows ? 'smartvpn/lifecycle' : 'smartvpn/host');
    final calls = <MethodCall>[];
    tester.binding.defaultBinaryMessenger.setMockMethodCallHandler(channel,
        (call) async {
      calls.add(call);
      return null;
    });
    addTearDown(() => tester.binding.defaultBinaryMessenger
        .setMockMethodCallHandler(channel, null));
    await tester.pumpWidget(MaterialApp(home: CfNextDialog(workspace: panels)));
    await tester.pumpAndSettle();
    expect(find.text('已保存的优选入口（0）'), findsOneWidget);
    expect(
        find.text('https://panel.example:8443/FreshPanel/sub'), findsOneWidget);
    final web = await tester.runAsync(() => panels.webUrl(panel));
    addTearDown(panels.closeWeb);
    await tester.ensureVisible(find.text('打开完整面板'));
    await tester.tap(find.text('打开完整面板'));
    await tester.pumpAndSettle();
    expect(calls.single.method, 'openCfPanel');
    expect(calls.single.arguments, web.toString());
    expect(web!.host, '127.0.0.1');
    expect(web.fragment, hasLength(44));
    await tester.ensureVisible(find.text('自动识别'));
    await tester.tap(find.text('自动识别'));
    await tester.pumpAndSettle();
    await tester.tap(find.text('Clash').last);
    await tester.pumpAndSettle();
    expect(find.text('https://panel.example:8443/FreshPanel/sub/clash'),
        findsOneWidget);
    await tester.ensureVisible(find.text('下载测速：前 3 个'));
    await tester.tap(find.text('下载测速：前 3 个'));
    await tester.pumpAndSettle();
    await tester.tap(find.text('下载测速：全部').last);
    await tester.pumpAndSettle();
    await tester.ensureVisible(find.text('开始入口优选'));
    await tester.tap(find.text('开始入口优选'));
    await tester.pumpAndSettle();
    expect(find.text('候选 2 个，通过延迟检测 1 个，进入下载测速 1 个'), findsOneWidget);
    expect(find.text('订阅原入口 · 30 ms · 2.10 Mbps'), findsOneWidget);
    expect(find.text('22 ms · 8.00 Mbps · 订阅域名新增'), findsOneWidget);
    expect(find.text('DNS 解析失败（1）'), findsOneWidget);
    await tester.ensureVisible(find.text('104.16.0.1'));
    await tester.tap(find.text('104.16.0.1'));
    await tester.pumpAndSettle();
    await tester.ensureVisible(find.text('加入自定义订阅（1）'));
    await tester.tap(find.text('加入自定义订阅（1）'));
    await tester.pumpAndSettle();
    expect((cfg['preferredIPs'] as List).single['ip'], '104.16.0.1');
    expect(find.text('已保存的优选入口（1）'), findsOneWidget);
  });

  testWidgets('本地优选在未登录时直接使用粘贴的节点', (tester) async {
    const node = 'trojan://test@panel.example:443?type=ws&security=tls';
    final calls = <String>[];
    final panels = PanelWorkspace((_) async => {'panels': []},
        (uri, ipv6, addresses, downloadLimit) async {
      calls.add(uri);
      return {
        'dnsErrors': <String, String>{},
        'candidateTotal': 1,
        'candidateConnected': 1,
        'latencyOnly': [],
        'candidateDownloads': 1,
        'rows': [
          {'ip': '104.16.0.3', 'ms': 20, 'mbps': 7.0}
        ],
        'errors': [
          {'ip': null, 'error': 'TLS reset'}
        ],
        'port': 443
      };
    });
    await tester.pumpWidget(MaterialApp(home: CfNextDialog(workspace: panels)));
    await tester.pumpAndSettle();
    await tester.tap(find.text('本地 IP 优选'));
    await tester.pumpAndSettle();
    await tester.enterText(find.byType(TextField), node);
    await tester.ensureVisible(find.text('开始入口优选'));
    await tester.tap(find.text('开始入口优选'));
    await tester.pumpAndSettle();
    expect(calls, [node]);
    expect(find.text('测速失败（1）'), findsOneWidget);
    await tester.ensureVisible(find.text('送到面板上报（1）'));
    await tester.tap(find.text('送到面板上报（1）'));
    await tester.pumpAndSettle();
    expect(panels.pending.single['ip'], '104.16.0.3');
    expect(panels.pendingHost, 'panel.example');
    expect(find.text('登录后可上报 1 个已选入口。'), findsOneWidget);
  });

  test('Pages 发布响应中断后复用原 KV、项目和已创建的部署', () async {
    final asset = File(PanelPages.asset).readAsBytesSync();
    Json? project;
    String? release;
    int namespaces = 0, uploads = 0;
    CfResponse response(Object data) => CfResponse(
        200, utf8.encode(jsonEncode({'success': true, 'result': data})), []);
    final draft = PanelPages(send: (method, uri, headers, body) async {
      final path = uri.pathSegments;
      if (path.last == 'namespaces') {
        if (method == 'GET') return response([]);
        namespaces++;
        return response({'id': 'kv'});
      }
      if (path.last == 'projects') {
        expect(project, isNull);
        project = {
          ...jsonDecode(utf8.decode(body)) as Json,
          'subdomain': 'my-project.pages.dev'
        };
        return response(project!);
      }
      if (path.last == 'deployments') {
        if (method == 'GET') {
          return response([
            {
              'id': 'published',
              'deployment_trigger': {
                'metadata': {'commit_hash': release}
              }
            }
          ]);
        }
        uploads++;
        release = RegExp(r'name="commit_hash"\r\n\r\n([0-9a-f]{40})')
            .firstMatch(utf8.decode(body))!
            .group(1);
        throw const SocketException('服务器创建部署后连接中断');
      }
      if (path.last == 'published') {
        return response({
          'latest_stage': {'name': 'deploy', 'status': 'success'}
        });
      }
      expect(method, 'GET');
      if (project == null) return CfResponse(404, [], []);
      return response(project!);
    });
    Future<Uri> deploy() => draft.deployStandalone(
        'a' * 32, 'token', 'admin', 'test-password', asset, (_) {});
    await expectLater(deploy(), throwsA(isA<SocketException>()));
    expect(await deploy(), Uri.parse('https://my-project.pages.dev/admin'));
    expect(namespaces, 1);
    expect(uploads, 1);
  });

  test(
      'Pages retries only when a newly created project or deployment is not visible',
      () async {
    final account = 'a' * 32;
    late PanelPages pages;
    CfResponse json(int code, Json result) => CfResponse(
        code,
        utf8.encode(jsonEncode({'success': code == 200, 'result': result})),
        []);
    final calls = <String>[];
    int uploads = 0, polls = 0, delays = 0;
    CfResponse notVisible(int code) => CfResponse(
        404,
        utf8.encode(jsonEncode({
          'success': false,
          'errors': [
            {'code': code}
          ]
        })),
        []);
    pages = PanelPages(delay: (_) async {
      delays++;
    }, send: (m, u, h, b) async {
      final path = u.path.replaceFirst('/client/v4/accounts/$account/', '');
      calls.add('$m $path');
      expect(u.host, 'api.cloudflare.com');
      expect(h['Authorization'], 'Bearer test-token');
      if (path == 'workers/subdomain') return json(200, {'subdomain': 'owner'});
      if (path == 'pages/projects/${pages.name}') return json(404, {});
      if (path == 'pages/projects') {
        final data = jsonDecode(utf8.decode(b)) as Json;
        expect(
            data['deployment_configs']['production']['services']['CFNEXT']
                ['service'],
            'old-worker');
        return json(200, {...data, 'subdomain': 'test-entry.pages.dev'});
      }
      if (path.endsWith('/deployments')) {
        final form = utf8.decode(b);
        expect(form, contains('name="_worker.bundle"'));
        expect(form, contains(PanelPages.script));
        if (++uploads == 1) return notVisible(8000007);
        return json(200, {'id': 'test-id'});
      }
      expect(path, endsWith('/deployments/test-id'));
      if (++polls == 1) return notVisible(8000009);
      return json(200, {
        'latest_stage': {'name': 'deploy', 'status': 'success'}
      });
    });
    expect(
        await pages.create('https://old-worker.owner.workers.dev/admin',
            account, 'test-token', (_) {}),
        Uri.parse('https://test-entry.pages.dev/admin'));
    expect(calls, hasLength(7));
    expect(delays, 2);
  });

  test(
      'append retains previous addresses and uses only the authenticated API origin',
      () async {
    final cfg = <String, dynamic>{
      'mode': 'worker',
      'optimizer': {
        'subMode': 'custom',
        'subIncludeDefault': true,
        'count': 10
      },
      'src': {'native': true},
      'preferredDomains': 'https://other.example/addresses.txt',
      'preferredIPs': [
        {'ip': '2606:4700::1', 'port': 443, 'name': '原备注'}
      ]
    };
    final changes = <Json>[];
    bool auth = false, emitNewEntry = true, emitExtra = false;
    CfResponse json(Json v) => CfResponse(200, utf8.encode(jsonEncode(v)), []);
    Future<CfResponse> send(
        String method, Uri u, Map<String, String> h, List<int> body) async {
      expect(u.host, 'panel.example');
      if (method == 'POST' && u.path == '/entry') {
        expect(Uri.splitQueryString(utf8.decode(body))['password'], 'pw&+= 密码');
        auth = true;
        return CfResponse(
            200, utf8.encode('{"ok":true}'), [Cookie('luma_auth', 'test')]);
      }
      if (u.path == '/entry') {
        return CfResponse(
            200, utf8.encode(auth ? 'var APIPATH = "/instance";' : '登录'), []);
      }
      if (u.path == '/instance/sub/plain') {
        expect(h.containsKey('Cookie'), false);
        return CfResponse(
            200,
            utf8.encode('vless://example@[2606:4700::1]:443'
                '${emitNewEntry ? '\nvless://example@104.16.0.1:443' : ''}'
                '${emitExtra ? '\nvless://example@104.16.0.2:443' : ''}'),
            []);
      }
      expect(u.path, '/instance/api/config');
      expect(h['Cookie'], 'luma_auth=test');
      if (method == 'POST') {
        final patch = jsonDecode(utf8.decode(body)) as Json;
        changes.add(patch);
        cfg.addAll(patch);
      }
      return json({'ok': true, 'data': cfg});
    }

    final panel = await CfPanel.login('https://panel.example/entry', 'pw&+= 密码',
        send: send);
    final rows = [
      {'ip': '2606:4700:0:0:0:0:0:1', 'port': 443, 'name': '重复'},
      {'ip': '104.16.0.1', 'port': 443, 'name': '新入口'}
    ];
    expect(await panel.append(rows), 1);
    expect(await panel.append(rows), 0);
    expect(changes.length, 1);
    expect(cfg['preferredIPs'][0]['name'], '原备注');
    expect(cfg['optimizer'],
        {'subMode': 'custom', 'subIncludeDefault': false, 'count': 10});
    expect(cfg['src'], {'native': true, 'customPref': true});
    expect(cfg['preferredDomains'], 'https://other.example/addresses.txt');
    emitExtra = true;
    await expectLater(
        panel.append(rows),
        throwsA(isA<StateError>()
            .having((e) => e.message, 'reason', contains('仍下发了其它地址'))));
    emitExtra = false;
    emitNewEntry = false;
    await expectLater(
        panel.append(rows),
        throwsA(isA<StateError>()
            .having((e) => e.message, 'reason', contains('实际订阅'))));
    cfg['mode'] = 'home';
    await expectLater(panel.append(rows), throwsStateError);
    expect(changes.length, 1);
  });

  testWidgets(
      'node detail sends the prefix and only successful selected IPs to the panel',
      (tester) async {
    final panels = PanelWorkspace((_) async => {'panels': <String>[]},
        (uri, ipv6, addresses, downloadLimit) => throw StateError('意外调用面板优选'));
    final calls = <Json>[];
    await tester.pumpWidget(MaterialApp(
        home: CdnDialog(
            name: 'CDN',
            prefix: const ['JP'],
            sessions: const {'JP': 'fresh'},
            panels: panels,
            onSaved: () async {},
            post: (route, body) async {
              calls.add(body);
              return {
                'dnsErrors': <String, String>{},
                'candidateTotal': 2,
                'candidateConnected': 2,
                'latencyOnly': [
                  {'ip': '104.16.0.2', 'ms': 65}
                ],
                'candidateDownloads': 1,
                'rows': [
                  {'ip': null, 'ms': 2, 'mbps': 10},
                  {'ip': '104.16.0.1', 'ms': 4, 'mbps': 6}
                ],
                'errors': [],
                'fingerprint': 'test',
                'port': 443
              };
            })));
    await tester.tap(find.text('下载测速：前 3 个'));
    await tester.pumpAndSettle();
    await tester.tap(find.text('下载测速：前 1 个').last);
    await tester.pumpAndSettle();
    await tester.tap(find.text('开始优选'));
    await tester.pumpAndSettle();
    expect(find.text('65 ms · 未选入下载测速'), findsOneWidget);
    expect(calls.single, {
      'name': 'CDN',
      'downloadLimit': 1,
      'prefix': ['JP'],
      'ipv6': false,
      'sessions': {'JP': 'fresh'}
    });
    await tester.tap(find.text('上报面板（1）'));
    await tester.pumpAndSettle();
    expect(panels.pending, [
      {'ip': '104.16.0.1', 'port': 443, 'name': 'CDN'}
    ]);
    expect(find.text('登录后可上报 1 个已选入口。'), findsOneWidget);
  });

  test('invalid script never creates a Worker or KV', () async {
    final draft = WorkerDeployment(
        send: (_, __, ___, ____) async => throw StateError('校验失败前不应发送请求'));
    await expectLater(
        draft.create('a' * 32, 'token', 'panel', 'admin', 'password',
            gzip.encode([42]), (_) {}),
        throwsFormatException);
  });
}
