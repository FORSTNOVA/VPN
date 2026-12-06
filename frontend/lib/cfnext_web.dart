import 'dart:convert';
import 'dart:io';
import 'dart:math';
import 'dart:typed_data';

import 'cfnext.dart';

/// One browser tab uses the same authenticated Worker session as the app.
class PanelWeb {
  PanelWeb._(this.panel, this._server, this._ingressProbe);
  final CfPanel panel;
  final HttpServer _server;
  final Future<Json> Function(String ip, int port)? _ingressProbe;
  final _key = base64Url
      .encode(List<int>.generate(32, (_) => Random.secure().nextInt(256)));
  String get _authority => '127.0.0.1:${_server.port}';
  Uri get url => Uri.http(_authority, '/').replace(fragment: _key);

  static Future<PanelWeb> start(CfPanel panel,
      {Future<Json> Function(String ip, int port)? ingressProbe}) async {
    final server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
    final web = PanelWeb._(panel, server, ingressProbe);
    server.listen(web._handle);
    return web;
  }

  Future<void> close() => _server.close(force: true);

  Future<void> _handle(HttpRequest req) async {
    final res = req.response;
    res.headers.set('Cache-Control', 'no-store');
    res.headers.set('Referrer-Policy', 'no-referrer');
    res.headers.set('Content-Security-Policy',
        "frame-ancestors 'none'; object-src 'none'; worker-src 'none'; base-uri 'none'; form-action 'none'");
    res.headers.set('X-Content-Type-Options', 'nosniff');
    try {
      final origin = req.headers.value('origin');
      if (req.headers.value('host') != _authority ||
          (origin != null && origin != 'http://$_authority')) {
        res.statusCode = 403;
      } else if (req.method == 'GET' &&
          (req.uri.path == '/' ||
              req.uri.path == panel.loginUrl.path ||
              req.uri.path == '/${panel.api.pathSegments.first}')) {
        res.headers.contentType = ContentType.html;
        res.write(_bootstrap);
      } else if (req.headers.value('x-smartvpn-tab') != _key) {
        res.statusCode = 403;
      } else if (req.method == 'GET' && req.uri.path == '/_smartvpn/ingress'
          && _ingressProbe != null) {
        final ip = req.uri.queryParameters['ip'];
        final port = int.tryParse(req.uri.queryParameters['port'] ?? '');
        if (ip == null || port == null) {
          res.statusCode = 400;
        } else {
          res.headers.contentType = ContentType.json;
          res.write(jsonEncode(await _ingressProbe(ip, port)));
        }
      } else if (req.method == 'GET' &&
          req.uri.path == '/_smartvpn/dashboard') {
        res.headers.contentType = ContentType.html;
        var html = await panel.dashboard();
        if (_ingressProbe != null) {
          final browserProbe = RegExp(
              r'function pingIp\(ip, port, timeout\)\{[\s\S]*?(?=function localTest\()');
          if (!browserProbe.hasMatch(html)) throw StateError('此版本的网页面板没有受支持的测速入口');
          html = html.replaceFirst(browserProbe, _nativeProbe)
              .replaceFirst('本地（浏览器）→ 目标 IP', 'SmartVPN 本机 → CDN 入口（TCP）')
              .replaceFirst('ok: r.ok, latency: r.latency', 'ok: r.ok, latency: r.latency, error: r.error')
              .replaceFirst("var lag = ok ? (r.latency + 'ms') : '超时';", "var lag = ok ? (r.latency + 'ms') : '失败';")
              .replaceFirst("(ok ? '可用' : '超时')", "(ok ? 'TCP 可达' : '失败')")
              .replaceFirst('    tb.appendChild(tr);\n  });\n}\nfunction useIp',
                  "    if (r.error) tr.children[1].title = r.error;\n    tb.appendChild(tr);\n  });\n}\nfunction useIp");
        }
        const call = "fetch(APIPATH + '/api/' + p, opts)";
        if (!html.contains(call)) throw StateError('此版本的网页面板没有受支持的 API 入口');
        res.write(html
            .replaceAll('location.origin', jsonEncode(panel.loginUrl.origin))
            .replaceAll('location.hostname', jsonEncode(panel.loginUrl.host))
            .replaceFirst(call,
                """fetch(APIPATH + '/api/' + p, Object.assign({}, opts, {headers: Object.assign({}, opts && opts.headers, {'X-SmartVPN-Tab': sessionStorage.getItem('panel-tab')})}))"""));
      } else {
        final path = req.uri.pathSegments;
        if (path.length != 3 ||
            path[0] != panel.api.pathSegments.first ||
            path[1] != 'api' ||
            !RegExp(r'^[a-z]+$').hasMatch(path[2]) ||
            !['GET', 'POST'].contains(req.method)) {
          res.statusCode = 404;
        } else {
          final body = BytesBuilder(copy: false);
          await for (final part in req) {
            if (body.length + part.length > 8 * 1024 * 1024) {
              throw const FormatException('请求超过 8 MiB');
            }
            body.add(part);
          }
          final reply = await panel.webApi(req.method, path[2],
              req.uri.hasQuery ? req.uri.query : null, body.takeBytes());
          res.statusCode = reply.status;
          res.headers.contentType = ContentType.json;
          res.add(reply.bytes);
        }
      }
    } catch (error) {
      res.statusCode = 502;
      res.headers.contentType = ContentType.json;
      res.write(jsonEncode({'ok': false, 'msg': error.toString()}));
    } finally {
      await res.close();
    }
  }

  static const _nativeProbe = '''
async function pingIp(ip, port) {
  try {
    const query = new URLSearchParams({ip: ip, port: port});
    const response = await fetch('/_smartvpn/ingress?' + query, {
      headers: {'X-SmartVPN-Tab': sessionStorage.getItem('panel-tab')}
    });
    const result = await response.json();
    if (!response.ok) throw Error(result.msg || ('HTTP ' + response.status));
    return result;
  } catch (error) {
    return {ok: false, latency: -1, error: String(error)};
  }
}
''';

  static const _bootstrap =
      '''<!doctype html><html lang="zh-CN"><meta charset="utf-8">
<title>CFNext 面板</title><p id="state">正在打开 CFNext 面板…</p><script>
(async function(){
  if (location.hash) {
    sessionStorage.setItem('panel-tab', location.hash.slice(1));
    history.replaceState(null, '', location.pathname);
  }
  const key = sessionStorage.getItem('panel-tab');
  if (!key) throw Error('请从 SmartVPN 打开完整面板');
  const r = await fetch('/_smartvpn/dashboard', {headers:{'X-SmartVPN-Tab':key}});
  if (!r.ok) throw Error('打开面板失败（HTTP '+r.status+'） '+await r.text());
  const html = await r.text();
  document.open(); document.write(html); document.close();
})().catch(e => document.getElementById('state').textContent = e.message);
</script></html>''';
}
