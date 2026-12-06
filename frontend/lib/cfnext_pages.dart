import 'dart:async';
import 'dart:convert';
import 'dart:math';
import 'dart:io';
import 'package:crypto/crypto.dart';
import 'cfnext.dart';

/// Wait until the production hostname can establish a panel session.
Future<CfPanel> connectPagesPanel(
    Uri url, String password, CfRequest send) async {
  final elapsed = Stopwatch()..start();
  String last;
  do {
    try {
      final r = await send('GET', url, {'Accept': 'text/html'}, []);
      if (r.status == 200 && r.text.contains('type="password"')) {
        return await CfPanel.login(url.toString(), password,
            send: send, readyForm: r);
      }
      if (![200, 404, 502, 503, 504, 522, 523, 524].contains(r.status)) {
        throw HttpException('Pages 登录页返回 HTTP ${r.status}，面板地址已保存');
      }
      last = 'HTTP ${r.status}，登录页尚未就绪';
    } on CfHttpError catch (e) {
      if (e.status != 522) rethrow;
      last = e.message;
    } on SocketException catch (e) {
      last = e.message;
    } on TimeoutException catch (e) {
      last = e.toString();
    }
    if (elapsed.elapsed >= const Duration(seconds: 45)) break;
    await Future<void>.delayed(const Duration(seconds: 2));
  } while (true);
  throw HttpException('Pages 已部署，当前网络尚未建立面板会话（$last）。可从已保存地址继续登录');
}

/// A create-only Pages deployment. The project name stays stable across retries.
class PanelPages {
  PanelPages(
      {CfRequest send = cfRequest,
      Future<void> Function(Duration) delay = Future<void>.delayed})
      : _send = send,
        _delay = delay;
  final CfRequest _send;
  final Future<void> Function(Duration) _delay;
  final name =
      'cfnext-${List.generate(12, (_) => Random.secure().nextInt(256).toRadixString(16).padLeft(2, '0')).join()}';
  String? _owner;
  String? _deployment;
  String? _kv;
  bool _requestedProject = false;
  bool _submitted = false;
  bool get started => _owner != null;
  static const script =
      'export default { fetch(request, env) { return env.CFNEXT.fetch(request); } };';

  Future<Uri> create(String address, String account, String token,
      void Function(String) progress) async {
    final url = panelAddress(address);
    final host = RegExp(r'^([a-z0-9-]+)\.([a-z0-9-]+)\.workers\.dev$')
        .firstMatch(url.host);
    if (host == null ||
        url.hasPort ||
        !RegExp(r'^[a-f0-9]{32}$').hasMatch(account) ||
        token.isEmpty) {
      throw const FormatException('请填写原 Worker 面板地址、账户 ID 和 API 令牌');
    }
    final worker = host.group(1)!;
    final owner = '$account/${url.host}';
    if (_owner != null && _owner != owner) {
      throw StateError('请使用创建此入口时的账户和 Worker');
    }
    final api = CfAccountApi(account, token, _send);
    progress('核对 Worker 所属账户');
    final sub = (await api.call('GET', 'workers/subdomain'))['result'] as Json;
    if (sub['subdomain'] != host.group(2)) {
      throw StateError('Worker 不属于当前账户的 workers.dev 子域名');
    }
    final cfg = {
      'services': {
        'CFNEXT': {'service': worker}
      },
      'compatibility_date': '2025-04-01'
    };
    return _publish(
        api,
        owner,
        url.path,
        {'production': cfg},
        script,
        (config) =>
            config['production']?['services']?['CFNEXT']?['service'] == worker,
        progress);
  }

  // Unmodified _worker.js from CFNext's single-file Pages archive at WorkerDeployment.revision.
  static const asset = 'assets/cfnext-pages-3.1.8.js.gz';
  Future<Uri> deployStandalone(
      String account,
      String token,
      String entry,
      String password,
      List<int> compressed,
      void Function(String) progress) async {
    if (!RegExp(r'^[a-fA-F0-9]{32}$').hasMatch(account) ||
        token.isEmpty ||
        !RegExp(r'^[A-Za-z0-9_-]{1,64}$').hasMatch(entry) ||
        password.length < 8) {
      throw const FormatException('请检查账户 ID、API 令牌、登录路径和面板密码（至少 8 位）');
    }
    final owner = '$account/pages/$entry';
    if (_owner != null && _owner != owner) {
      throw StateError('请使用创建此 Pages 项目时的账户和登录路径');
    }
    final source = utf8.decode(cfNextDeploymentSource(compressed));
    final api = CfAccountApi(account, token, _send);
    _owner = owner;
    progress('准备专用 KV · $name');
    _kv ??= await api.namespace(name);
    final cfg = {
      'compatibility_date': '2025-04-01',
      'kv_namespaces': {
        'K': {'namespace_id': _kv}
      },
      'env_vars': {
        'L': {'type': 'plain_text', 'value': entry},
        'ADMIN': {'type': 'secret_text', 'value': password}
      },
    };
    bool matches(Json config) => ['production', 'preview'].every((kind) {
          final env = config[kind] as Json;
          return env['kv_namespaces']?['K']?['namespace_id'] == _kv &&
              env['env_vars']?['L']?['value'] == entry &&
              env['env_vars']?['ADMIN']?['type'] == 'secret_text';
        });
    return _publish(api, owner, '/$entry', {'production': cfg, 'preview': cfg},
        source, matches, progress);
  }

  // Cloudflare may acknowledge creation before its deployment API can see the
  // new resource. Retry only the documented action's specific missing ID.
  Future<Json> _waitForVisibility(
      int code, Future<Json> Function() call) async {
    for (var attempt = 0;; attempt++) {
      try {
        return await call();
      } on CfApiError catch (error) {
        if (attempt == 14 ||
            error.status != 404 ||
            error.codes.length != 1 ||
            !error.codes.contains(code)) {
          rethrow;
        }
        await _delay(const Duration(seconds: 2));
      }
    }
  }

  Future<Uri> _publish(
      CfAccountApi api,
      String owner,
      String loginPath,
      Json configs,
      String moduleSource,
      bool Function(Json) matches,
      void Function(String) progress) async {
    final path = 'pages/projects/$name';
    progress('准备 Pages 项目 $name');
    final prior = await api.request('GET', path);
    late Json project;
    if (prior.status == 404) {
      _owner = owner;
      _requestedProject = true;
      project = (await api.call('POST', 'pages/projects',
          body: utf8.encode(jsonEncode({
            'name': name,
            'production_branch': 'main',
            'deployment_configs': configs,
          }))))['result'] as Json;
    } else {
      project = CfAccountApi.checked(prior, '读取 Pages 项目')['result'] as Json;
      if (!_requestedProject || _owner != owner) {
        throw StateError('此 Pages 项目名称已被使用');
      }
    }
    if (!matches(project['deployment_configs'] as Json)) {
      throw StateError('Pages 返回的绑定与本次部署不一致');
    }
    final domain = project['subdomain'] as String;
    if (!RegExp(r'^[a-z0-9-]+\.pages\.dev$').hasMatch(domain)) {
      throw StateError('Pages 返回了无效的生产域名');
    }
    final releaseId = sha1.convert(utf8.encode('$name/$owner')).toString();
    if (_deployment == null && _submitted) {
      final history = (await api.call(
          'GET', '$path/deployments?env=production'))['result'] as List;
      final ours = history.cast<Json>().where((d) =>
          d['deployment_trigger']?['metadata']?['commit_hash'] == releaseId);
      if (ours.isNotEmpty) _deployment = ours.first['id'] as String;
    }
    if (_deployment == null) {
      progress('发布 Pages 入口');
      final inner = 'module-$name', outer = 'pages-$name';
      String part(String boundary, String field, String value,
              {String? file, String? type}) =>
          '--$boundary\r\nContent-Disposition: form-data; name="$field"${file == null ? '' : '; filename="$file"'}\r\n${type == null ? '' : 'Content-Type: $type\r\n'}\r\n$value\r\n';
      final module = [
        part(inner, 'metadata', '{"main_module":"_worker.js","bindings":{}}',
            file: 'metadata.json', type: 'application/json'),
        part(inner, '_worker.js', moduleSource,
            file: '_worker.js', type: 'application/javascript+module'),
        '--$inner--\r\n'
      ].join();
      final form = [
        part(outer, 'branch', 'main'),
        part(outer, 'commit_hash', releaseId),
        part(outer, 'manifest', '{}'),
        part(outer, '_worker.bundle', module,
            file: '_worker.bundle',
            type: 'multipart/form-data; boundary=$inner'),
        '--$outer--\r\n'
      ].join();
      _submitted = true;
      final deployment = (await _waitForVisibility(
          8000007,
          () => api.call('POST', '$path/deployments',
              body: utf8.encode(form),
              type: 'multipart/form-data; boundary=$outer')))['result'] as Json;
      _deployment = deployment['id'] as String;
    }
    progress('等待 Pages 生产部署生效');
    for (var i = 0; i < 30; i++) {
      final deployment = (await _waitForVisibility(
              8000009,
              () =>
                  api.call('GET', '$path/deployments/$_deployment')))['result']
          as Json;
      final stage = deployment['latest_stage'] as Json;
      if (stage['status'] == 'failure' || stage['status'] == 'canceled') {
        _deployment = null;
        _submitted = false;
        throw StateError('Pages 部署失败：${stage['name']} · ${stage['status']}');
      }
      if (stage['name'] == 'deploy' && stage['status'] == 'success') {
        return Uri.https(domain, loginPath);
      }
      await _delay(const Duration(seconds: 2));
    }
    throw StateError('Pages 仍在部署，可再次点击查看同一部署的进度');
  }
}
