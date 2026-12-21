import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:math';
import 'dart:typed_data';

import 'package:crypto/crypto.dart';

typedef Json = Map<String, dynamic>;

String cdnCandidateCounts(Json report) =>
    "候选 ${report['candidateTotal']} 个，通过延迟检测 ${report['candidateConnected']} 个，进入下载测速 ${report['candidateDownloads']} 个";

class CfHttpError extends HttpException {
  CfHttpError(String operation, this.status)
      : super('$operation 失败（HTTP $status）');

  final int status;
}

class CfResponse {
  CfResponse(this.status, this.bytes, this.cookies);
  final int status;
  final List<int> bytes;
  final List<Cookie> cookies;
  String get text => utf8.decode(bytes);
  void checkStatus(String operation) {
    if (status < 200 || status >= 300) {
      throw CfHttpError(operation, status);
    }
  }

  Json object(String operation) {
    checkStatus(operation);
    final obj = jsonDecode(text);
    if (obj is! Json) throw FormatException('$operation 返回了无效的 JSON');
    return obj;
  }
}

typedef CfRequest = Future<CfResponse> Function(
    String method, Uri uri, Map<String, String> headers, List<int> body);

Future<CfResponse> cfRequest(
        String method, Uri uri, Map<String, String> headers, List<int> body) =>
    _request(method, uri, headers, body, direct: false);

Future<CfResponse> cfDirectRequest(
        String method, Uri uri, Map<String, String> headers, List<int> body) =>
    _request(method, uri, headers, body, direct: true);

Future<CfResponse> _request(
    String method, Uri uri, Map<String, String> headers, List<int> body,
    {required bool direct, InternetAddress? entry}) async {
  final client = HttpClient()..connectionTimeout = const Duration(seconds: 10);
  if (direct) client.findProxy = (_) => 'DIRECT';
  if (entry != null) {
    client.connectionFactory = (url, _, proxyPort) async {
      final task = await Socket.startConnect(entry, url.port);
      Socket? connected;
      return ConnectionTask.fromSocket(task.socket.then((socket) {
        connected = socket;
        return SecureSocket.secure(socket, host: url.host);
      }), () {
        task.cancel();
        connected?.destroy();
      });
    };
  }
  Future<CfResponse> send() async {
    final req = await client.openUrl(method, uri);
    req.followRedirects = false;
    headers.forEach(req.headers.set);
    if (body.isNotEmpty) req.add(body);
    final res = await req.close();
    final bytes = BytesBuilder(copy: false);
    await for (final chunk in res) {
      if (bytes.length + chunk.length > 8 * 1024 * 1024) {
        throw const FormatException('服务器响应超过 8 MiB');
      }
      bytes.add(chunk);
    }
    return CfResponse(res.statusCode, bytes.takeBytes(), res.cookies);
  }

  try {
    return await send().timeout(const Duration(seconds: 60));
  } finally {
    client.close(force: true);
  }
}

CfRequest panelTransport(String ip) {
  if (ip.trim().isEmpty) return cfDirectRequest;
  final entry = InternetAddress.tryParse(ip.trim());
  if (entry == null) throw const FormatException('直连入口必须是 IPv4 或 IPv6 地址');
  return (method, uri, headers, body) =>
      _request(method, uri, headers, body, direct: true, entry: entry);
}

Uri panelAddress(String value) {
  final uri = Uri.parse(value.trim());
  final segments = uri.pathSegments.where((s) => s.isNotEmpty).toList();
  if (uri.scheme != 'https' ||
      uri.host.isEmpty ||
      uri.userInfo.isNotEmpty ||
      uri.hasQuery ||
      uri.hasFragment ||
      segments.length != 1 ||
      segments.single.contains('/') ||
      ['.', '..'].contains(segments.single)) {
    throw const FormatException(
        '请输入包含登录路径的 HTTPS 面板地址，例如 https://example.workers.dev/admin');
  }
  return uri.replace(pathSegments: segments);
}

class CfPanel {
  CfPanel._(this.loginUrl, this.api, this._cookie, this._send);
  final Uri loginUrl;
  final Uri api;
  final String _cookie;
  final CfRequest _send;

  Json _authenticated(CfResponse response, String operation) {
    if (response.status == 403 && response.text.trimLeft().startsWith('{')) {
      final error = jsonDecode(response.text);
      if (error is Map && error['msg'] == '未授权（需要管理密码）') {
        throw HttpException('$operation 失败（HTTP 403），面板会话已失效，请重新连接面板');
      }
    }
    return response.object(operation);
  }

  static Future<CfPanel> login(String address, String password,
      {CfRequest send = cfDirectRequest, CfResponse? readyForm}) async {
    final url = panelAddress(address);
    if (password.isEmpty) throw const FormatException('请输入面板密码');
    final form =
        readyForm ?? await send('GET', url, {'Accept': 'text/html'}, []);
    form.checkStatus('读取登录页');
    if (form.text.contains('<title>初始化</title>')) {
      throw const FormatException('请先在 CFNext 完成首次密码设置');
    }
    final response = await send(
        'POST',
        url,
        {'Content-Type': 'application/x-www-form-urlencoded'},
        utf8.encode(Uri(queryParameters: {'password': password}).query));
    final data = response.object('登录面板');
    if (data['ok'] != true) throw const FormatException('面板拒绝登录');
    final cookie = response.cookies.singleWhere(
        (c) => c.name == 'luma_auth' && c.value.isNotEmpty,
        orElse: () => throw const FormatException('登录成功响应中缺少面板会话'));
    final header = '${cookie.name}=${cookie.value}';
    final html =
        await send('GET', url, {'Cookie': header, 'Accept': 'text/html'}, []);
    html.checkStatus('读取面板');
    // CFNext publishes the API prefix in its authenticated control panel.
    final match = RegExp(r'var APIPATH\s*=\s*("([^"\\]|\\.)*")\s*;')
        .firstMatch(html.text);
    if (match == null) throw const FormatException('面板未提供支持的 CFNext API 路径');
    final path = jsonDecode(match.group(1)!) as String;
    if (!RegExp(r'^/[a-zA-Z0-9._~-]+$').hasMatch(path) ||
        path == '/..' ||
        path == '/.') {
      throw const FormatException('面板返回了无效的 API 路径');
    }
    return CfPanel._(url, url.replace(path: '$path/api/config'), header, send);
  }

  Future<Json> _config(String method, [Json? patch]) async {
    final response = await _send(
        method,
        api,
        {'Cookie': _cookie, 'Content-Type': 'application/json'},
        patch == null ? [] : utf8.encode(jsonEncode(patch)));
    final result = _authenticated(response, '$method 面板配置');
    if (result['ok'] != true || result['data'] is! Json) {
      throw const FormatException('面板拒绝读取或保存配置');
    }
    return result['data'] as Json;
  }

  Future<Json> read() => _config('GET');

  Future<String> dashboard() async {
    final res = await _send(
        'GET', loginUrl, {'Cookie': _cookie, 'Accept': 'text/html'}, []);
    res.checkStatus('打开网页面板');
    if (!res.text.contains('var APIPATH =')) {
      throw StateError('面板会话已失效，请重新连接面板');
    }
    return res.text;
  }

  Future<CfResponse> webApi(
          String method, String operation, String? query, List<int> body) =>
      _send(
          method,
          api.replace(
              pathSegments: [...api.pathSegments.take(2), operation],
              query: query),
          {'Cookie': _cookie, 'Content-Type': 'application/json'},
          body);

  Uri subscription(Json cfg, String format) {
    final alias = (cfg['subUrl'] as String? ?? '')
        .trim()
        .replaceAll(RegExp(r'^/+|/+$'), '')
        .replaceFirst(RegExp(r'/sub$', caseSensitive: false), '');
    if (alias.isNotEmpty && !RegExp(r'^[A-Za-z0-9]{3,64}$').hasMatch(alias)) {
      throw const FormatException('面板的自定义订阅路径无效');
    }
    final path = (cfg['path'] as String? ?? '').trim();
    final uuid = (cfg['uuid'] as String? ?? '').trim();
    final segment = alias.isNotEmpty
        ? alias
        : path.isNotEmpty
            ? path
            : uuid.isNotEmpty
                ? uuid
                : api.pathSegments.first;
    final key = segment.replaceAll(RegExp(r'^/+|/+$'), '');
    if (key.isEmpty || key.contains('/') || key == '.' || key == '..') {
      throw const FormatException('面板返回了无效的订阅路径');
    }
    return loginUrl
        .replace(pathSegments: [key, 'sub', if (format.isNotEmpty) format]);
  }

  Future<(String, List<String>)> probeSource() async {
    final response = await _send(
        'GET', api.resolve('sub?fmt=plain'), {'Cookie': _cookie}, []);
    final data = _authenticated(response, '读取面板测速节点');
    if (data['ok'] != true || data['body'] is! String) {
      throw const FormatException('面板未能生成明文订阅，请在完整面板检查节点配置');
    }
    Uri? first;
    String? firstLine;
    final addresses = <String>{};
    for (final line in const LineSplitter().convert(data['body'] as String)) {
      final uri = Uri.tryParse(line.trim());
      if (uri != null &&
          (uri.scheme == 'vless' || uri.scheme == 'trojan') &&
          uri.host.isNotEmpty &&
          uri.queryParameters['type'] == 'ws' &&
          uri.queryParameters['security'] == 'tls') {
        first ??= uri;
        firstLine ??= line.trim();
        final query = uri.queryParameters;
        final reference = first.queryParameters;
        if (uri.port == first.port &&
            (query['sni'] ?? uri.host) == (reference['sni'] ?? first.host) &&
            (query['host'] ?? uri.host) == (reference['host'] ?? first.host)) {
          addresses.add(uri.host);
        }
      }
    }
    if (firstLine != null) return (firstLine, addresses.toList());
    throw const FormatException(
        '此订阅没有可用于 CDN 优选的 WebSocket + TLS 节点，请在完整面板检查 Worker 模式和节点协议');
  }

  Future<int> append(List<Json> rows) async {
    if (rows.isEmpty) throw const FormatException('请先选择测速通过的入口');
    final cfg = await read();
    if (cfg['mode'] != '' && cfg['mode'] != 'worker') {
      throw StateError('请先在面板选择 Worker 模式');
    }
    final original = (cfg['preferredIPs'] as List).cast<Json>();
    final merged = [...original];
    String key(Json row) {
      final ip = InternetAddress.tryParse(row['ip'] as String);
      final host =
          ip == null ? row['ip'] as String : base64.encode(ip.rawAddress);
      return '$host:${row['port'] ?? 443}';
    }

    final keys = merged.map(key).toSet();
    for (final row in rows) {
      if (keys.add(key(row))) merged.add(row);
    }
    final optimizer = cfg['optimizer'] as Json;
    // CFNext omits src on a fresh instance and treats its flags as unset.
    final sources = cfg['src'] as Json? ?? <String, dynamic>{};
    final needsMode = optimizer['subMode'] != 'custom' ||
        optimizer['subIncludeDefault'] == true ||
        sources['customPref'] != true;
    if (merged.length != original.length || needsMode) {
      await _config('POST', {
        'preferredIPs': merged,
        if (needsMode)
          'optimizer': {
            ...optimizer,
            'subMode': 'custom',
            'subIncludeDefault': false,
          },
        if (needsMode) 'src': {...sources, 'customPref': true},
      });
    }
    final saved =
        merged.length != original.length || needsMode ? await read() : cfg;
    final savedKeys =
        (saved['preferredIPs'] as List).cast<Json>().map(key).toSet();
    if (!savedKeys.containsAll(keys) ||
        saved['optimizer']['subMode'] != 'custom' ||
        saved['optimizer']['subIncludeDefault'] == true ||
        saved['src']['customPref'] != true) {
      throw StateError('面板写入后回读不一致，请刷新面板确认');
    }
    final live = await _send(
        'GET', subscription(saved, 'plain'), {'Accept': 'text/plain'}, []);
    live.checkStatus('验证实际订阅');
    final emitted = <String>{};
    for (final line in const LineSplitter().convert(live.text)) {
      final text = line.trim();
      if (text.isEmpty) continue;
      final uri = Uri.tryParse(text);
      if (uri == null || (uri.scheme != 'vless' && uri.scheme != 'trojan') ||
          uri.host.isEmpty || !uri.hasPort) {
        throw StateError('实际订阅包含无法验证的节点或内容');
      }
      emitted.add(key({'ip': uri.host, 'port': uri.port}));
    }
    if (!savedKeys.containsAll(emitted)) {
      throw StateError('入口已保存，但面板仍下发了其它地址。请更新 CFNext 部署后再刷新订阅。');
    }
    if (!emitted.containsAll(savedKeys)) {
      throw StateError('入口已保存，但实际订阅缺少已保存的地址。请检查面板的节点数量限制和协议，然后刷新订阅验证。');
    }
    return merged.length - original.length;
  }
}

class CfAccountApi {
  CfAccountApi(String account, this.token, this.send)
      : base = Uri.https('api.cloudflare.com', '/client/v4/accounts/$account/');
  final Uri base;
  final String token;
  final CfRequest send;

  Future<CfResponse> request(String method, String path,
          {List<int> body = const [], String type = 'application/json'}) =>
      send(method, base.resolve(path),
          {'Authorization': 'Bearer $token', 'Content-Type': type}, body);

  static Json checked(CfResponse response, String operation) {
    if (response.text.trimLeft().startsWith('{')) {
      final obj = jsonDecode(response.text) as Json;
      if (obj['success'] == true) {
        response.checkStatus(operation);
        return obj;
      }
      final errors = obj['errors'];
      throw CfApiError(
          '$operation 失败（HTTP ${response.status}）：$errors',
          response.status,
          errors is List
              ? errors
                  .whereType<Json>()
                  .map((e) => e['code'])
                  .whereType<int>()
                  .toSet()
              : <int>{});
    }
    response.checkStatus(operation);
    throw FormatException('$operation 返回了无效的 Cloudflare 响应');
  }

  Future<Json> call(String method, String path,
          {List<int> body = const [],
          String type = 'application/json'}) async =>
      checked(await request(method, path, body: body, type: type),
          'Cloudflare $method $path');

  Future<String> namespace(String title) async {
    for (var page = 1;; page++) {
      final reply =
          await call('GET', 'storage/kv/namespaces?per_page=100&page=$page');
      final list = (reply['result'] as List).cast<Json>();
      final found = list.where((v) => v['title'] == title);
      if (found.isNotEmpty) return found.single['id'] as String;
      if (list.length < 100) break;
    }
    final reply = await call('POST', 'storage/kv/namespaces',
        body: utf8.encode(jsonEncode({'title': title})));
    return reply['result']['id'] as String;
  }
}

class CfApiError extends HttpException {
  const CfApiError(super.message, this.status, this.codes);
  final int status;
  final Set<int> codes;
}

List<int> checkedCfNextPayload(List<int> compressed) {
  final raw = gzip.decode(compressed);
  if (sha256.convert(raw).toString() != WorkerDeployment.sourceHash) {
    throw const FormatException('CFNext 发布文件校验失败');
  }
  return raw;
}

List<int> cfNextDeploymentSource(List<int> compressed) {
  final source = utf8.decode(checkedCfNextPayload(compressed));
  // Exclude both list URLs and literal domains from the generated subscription.
  // The domain sources stored in KV remain available in other modes.
  const customDomains =
      'if("custom"===h){const t=e.nodeLimit?Math.min(Math.max(parseInt(e.nodeLimitCount)||1,1),1e3):5e3;m=await ie(e.preferredDomains||"",t,5e3,!1,!1,k)}';
  const preferredOnly =
      'if("custom"===h&&e.optimizer.subIncludeDefault!==true){u.preferredDomains=""}';
  final position = source.indexOf(customDomains);
  if (position < 0 || position != source.lastIndexOf(customDomains)) {
    throw const FormatException('CFNext 发布文件没有唯一的自定义订阅生成入口');
  }
  return utf8.encode(
      source.replaceFirst(customDomains, '$preferredOnly else $customDomains'));
}

// Deployment is create-only. One draft reuses its own resource names and can resume after a network error.
class WorkerDeployment {
  WorkerDeployment({CfRequest send = cfRequest}) : _send = send;
  final CfRequest _send;
  static const revision = 'ee96768ee553da3535d15ca69d607d29d98b8914';
  static const sourceHash =
      '7c25655393d7c467cc115b4d524d5e477e20b9713b80993131ef7ee80d426cc3';
  final _suffix = List.generate(12,
          (_) => Random.secure().nextInt(256).toRadixString(16).padLeft(2, '0'))
      .join();
  String? _owner;
  bool get started => _owner != null;
  String? namespace;
  bool uploaded = false;

  Future<Uri> create(
      String account,
      String token,
      String prefix,
      String entry,
      String password,
      List<int> compressed,
      void Function(String) progress) async {
    if (!RegExp(r'^[a-fA-F0-9]{32}$').hasMatch(account) ||
        token.trim().isEmpty ||
        !RegExp(r'^[a-z][a-z0-9-]{0,24}$').hasMatch(prefix) ||
        !RegExp(r'^[A-Za-z0-9_-]{1,64}$').hasMatch(entry) ||
        password.length < 8) {
      throw const FormatException('请检查账户 ID、令牌、Worker 前缀、登录路径及密码（至少 8 位）');
    }
    final script = cfNextDeploymentSource(compressed);
    final worker = '$prefix-$_suffix';
    final owner = '$account/$worker/$entry';
    if (_owner != null && _owner != owner) throw StateError('请使用同一份部署参数继续');
    final api = CfAccountApi(account, token, _send);
    final call = api.call;

    progress('检查 workers.dev 子域名');
    final sub = (await call('GET', 'workers/subdomain'))['result']['subdomain']
        as String;
    if (sub.isEmpty) throw StateError('请先在 Cloudflare 账户启用 workers.dev');
    if (!uploaded) {
      // A cryptographically random name identifies this draft's KV and Worker.
      // Listing first also recovers a KV creation whose response was lost.
      if (namespace == null) {
        progress('准备 KV · $worker');
        _owner = owner;
        namespace = await api.namespace(worker);
      }
      progress('上传 Worker · $worker（KV $namespace）');
      final metadata = {
        'main_module': 'worker.mjs',
        'compatibility_date': '2025-04-01',
        'bindings': [
          {'type': 'kv_namespace', 'name': 'K', 'namespace_id': namespace},
          {'type': 'plain_text', 'name': 'L', 'text': entry},
          {'type': 'secret_text', 'name': 'ADMIN', 'text': password},
        ]
      };
      final boundary = 'SmartVPN$_suffix';
      final bytes = BytesBuilder(copy: false)
        ..add(utf8.encode(
            '--$boundary\r\nContent-Disposition: form-data; name="metadata"\r\nContent-Type: application/json\r\n\r\n${jsonEncode(metadata)}\r\n--$boundary\r\nContent-Disposition: form-data; name="worker.mjs"; filename="worker.mjs"\r\nContent-Type: application/javascript+module\r\n\r\n'))
        ..add(script)
        ..add(utf8.encode('\r\n--$boundary--\r\n'));
      await call('PUT', 'workers/scripts/$worker',
          body: bytes.takeBytes(),
          type: 'multipart/form-data; boundary=$boundary');
      uploaded = true;
    }
    progress('启用 $worker.workers.dev · KV $namespace');
    await call('POST', 'workers/scripts/$worker/subdomain',
        body: utf8.encode('{"enabled":true,"previews_enabled":false}'));
    return Uri.https('$worker.$sub.workers.dev', '/$entry');
  }
}
