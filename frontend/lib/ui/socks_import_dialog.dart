import 'dart:convert';
import 'dart:io';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';

import '../tokens.dart';

const _authError = 'SOCKS5 认证需要同时提供用户名和密码';

class ParsedSocksProxy {
  const ParsedSocksProxy(
      this.host, this.port, this.username, this.password, this.name);

  final String host, username, password, name;
  final int port;

  String get endpoint => host.contains(':') ? '[$host]:$port' : '$host:$port';

  String toUri({String prefix = ''}) {
    final auth = username.isEmpty
        ? ''
        : '${Uri.encodeComponent(username)}:${Uri.encodeComponent(password)}@';
    final label = prefix.isEmpty ? name : '$prefix $name';
    return 'socks5://$auth$endpoint#${Uri.encodeComponent(label)}';
  }
}

class ParseError {
  const ParseError(this.lineNumber, this.raw, this.reason);
  final int lineNumber;
  final String raw, reason;
}

typedef SocksParseResult = ({
  List<ParsedSocksProxy> proxies,
  List<ParseError> errors
});
typedef SocksImportRequest = ({String source, String label, int count});

final _domainLabel = RegExp(r'^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$');
final _endpoint = RegExp(r'^(\[[^\]]+\]|[^:\s@]+):([^:]*)$');
final _fourFields = RegExp(r'^(\[[^\]]+\]|[^:\s@]+):(\d+):([^:]*):(.*)$');
final _scheme = RegExp(r'^[a-z][a-z0-9+.-]*://', caseSensitive: false);
final _tableSpace = RegExp(r' {2,}');
final _metadata = RegExp(
    r'^(?:working|active|online|offline|inactive|just now|never|[-—]|(?:\d+|a|an|one)\s+(?:seconds?|minutes?|hours?|days?|weeks?|months?|years?)\s+ago)$',
    caseSensitive: false);

ParsedSocksProxy _proxy(
    String host, String portText, String user, String pass, String name) {
  if (host.startsWith('[') && host.endsWith(']') && host.contains(':')) {
    host = host.substring(1, host.length - 1);
  }
  final domain = host.endsWith('.') ? host.substring(0, host.length - 1) : host;
  final bool valid;
  if (host.contains(':')) {
    valid = !host.contains('%') &&
        InternetAddress.tryParse(host)?.type == InternetAddressType.IPv6;
  } else if (RegExp(r'^[\d.]+$').hasMatch(host)) {
    valid = InternetAddress.tryParse(host)?.address == host;
  } else {
    valid =
        domain.length <= 253 && domain.split('.').every(_domainLabel.hasMatch);
  }
  if (!valid) throw const FormatException('代理地址必须是有效的 IP 或域名');
  final port = int.tryParse(portText);
  if (!RegExp(r'^\d+$').hasMatch(portText) ||
      port == null ||
      port < 1 ||
      port > 65535) {
    throw const FormatException('端口必须是 1 到 65535 的整数');
  }
  if (user.isEmpty != pass.isEmpty) throw const FormatException(_authError);
  if ([host, user, pass, name]
      .any((v) => v.contains(RegExp(r'[\x00-\x1f\x7f\uFFFD]')))) {
    throw const FormatException('字段中含有控制字符或损坏的文本');
  }
  final endpoint = host.contains(':') ? '[$host]:$port' : '$host:$port';
  return ParsedSocksProxy(
      host, port, user, pass, name.isEmpty ? endpoint : name);
}

String _decode(String value) {
  try {
    return Uri.decodeComponent(value);
  } on ArgumentError {
    throw const FormatException('URI 百分号编码无效');
  }
}

ParsedSocksProxy _parseAddress(String text) {
  final scheme = _scheme.stringMatch(text)?.toLowerCase();
  final uriMode = scheme != null;
  if (uriMode) {
    if (scheme != 'socks5://' && scheme != 'socks://') {
      throw const FormatException('仅支持 socks5:// 或 socks:// 链接');
    }
    text = text.substring(scheme.length);
  }
  final hash = text.indexOf('#');
  final name = hash < 0 ? '' : text.substring(hash + 1).trim();
  var address = hash < 0 ? text : text.substring(0, hash);
  if (uriMode && address.endsWith('/')) {
    address = address.substring(0, address.length - 1);
  }
  if (uriMode && address.contains(RegExp(r'[/\s?]'))) {
    throw const FormatException('SOCKS5 链接含有路径、查询或未编码的空白字符');
  }
  if (!uriMode) {
    final four = _fourFields.firstMatch(address);
    if (four != null) {
      if (four[3]!.isEmpty || four[4]!.isEmpty) {
        throw const FormatException(_authError);
      }
      return _proxy(four[1]!, four[2]!, four[3]!, four[4]!, name);
    }
  }
  final at = address.lastIndexOf('@');
  var user = '', pass = '';
  if (at >= 0) {
    final auth = address.substring(0, at);
    final colon = auth.indexOf(':');
    if (colon <= 0 || colon == auth.length - 1) {
      throw const FormatException(_authError);
    }
    user = auth.substring(0, colon);
    pass = auth.substring(colon + 1);
    if (uriMode) {
      user = _decode(user);
      pass = _decode(pass);
    }
  }
  final endpoint = address.substring(at + 1);
  final match = _endpoint.firstMatch(endpoint);
  if (match == null) {
    if (!uriMode && RegExp(r'^[^:]+:\d+:[^:]*$').hasMatch(endpoint)) {
      throw const FormatException(_authError);
    }
    throw const FormatException('无法识别代理格式，请检查地址、端口和分隔符');
  }
  return _proxy(
      match[1]!, match[2]!, user, pass, uriMode ? _decode(name) : name);
}

SocksParseResult parseSocksProxies(String input) {
  final proxies = <ParsedSocksProxy>[], errors = <ParseError>[];
  final used = <String>{}, nextSuffix = <String, int>{};
  final lines = const LineSplitter().convert(input);
  for (var i = 0; i < lines.length; i++) {
    final raw = lines[i], line = raw.trim();
    if (line.isEmpty || line.startsWith('#')) continue;
    // Tabs preserve empty cells, including a missing username or password.
    final cells =
        (raw.contains('\t') ? raw.split('\t') : line.split(_tableSpace))
            .map((s) => s.trim())
            .toList();
    if (cells.length >= 2 &&
        cells[1].toLowerCase() == 'port' &&
        const {'proxy address', 'ip address', 'host', 'ip', 'address'}
            .contains(cells.first.toLowerCase())) {
      continue;
    }
    try {
      ParsedSocksProxy proxy;
      if (cells.length > 1 &&
          (raw.contains('\t') ||
              !cells.first.contains(':') ||
              InternetAddress.tryParse(
                      cells.first.replaceAll(RegExp(r'^\[|\]$'), '')) !=
                  null)) {
        if (cells.length < 4) throw const FormatException('表格需要地址、端口、用户名、密码四列');
        final name = cells
            .skip(4)
            .where((s) => s.isNotEmpty && !_metadata.hasMatch(s))
            .join(' - ');
        proxy = _proxy(cells[0], cells[1], cells[2], cells[3], name);
      } else {
        proxy = _parseAddress(line);
      }
      final base = proxy.name;
      if (!used.add(base)) {
        var n = nextSuffix[base] ?? 2;
        while (!used.add('$base #$n')) {
          n++;
        }
        nextSuffix[base] = n + 1;
        proxy = ParsedSocksProxy(proxy.host, proxy.port, proxy.username,
            proxy.password, '$base #$n');
      }
      proxies.add(proxy);
    } on FormatException catch (error) {
      errors.add(ParseError(i + 1, raw, error.message));
    }
  }
  return (proxies: proxies, errors: errors);
}

class SocksImportDialog extends StatefulWidget {
  const SocksImportDialog({super.key});

  @override
  State<SocksImportDialog> createState() => _SocksImportDialogState();
}

class _SocksImportDialogState extends State<SocksImportDialog> {
  final batch = TextEditingController();
  String host = '',
      port = '',
      user = '',
      pass = '',
      name = '',
      label = '',
      prefix = '';
  bool single = false;
  String? clipboardError;
  SocksParseResult result = (proxies: [], errors: []);

  @override
  void dispose() {
    batch.dispose();
    super.dispose();
  }

  void reparse() {
    setState(() {
      if (!single) {
        result = parseSocksProxies(batch.text);
      } else if ([host, port, user, pass, name].every((s) => s.isEmpty)) {
        result = (proxies: [], errors: []);
      } else {
        try {
          result = (
            proxies: [
              _proxy(host.trim(), port.trim(), user, pass, name.trim())
            ],
            errors: []
          );
        } on FormatException catch (error) {
          result = (proxies: [], errors: [ParseError(1, '', error.message)]);
        }
      }
    });
  }

  Future<void> paste() async {
    try {
      final data = await Clipboard.getData(Clipboard.kTextPlain);
      if (!mounted) return;
      final text = data?.text;
      if (text == null || text.isEmpty) {
        setState(() => clipboardError = '剪贴板中没有文本');
        return;
      }
      batch.text = text;
      clipboardError = null;
      reparse();
    } on PlatformException catch (error) {
      if (mounted) setState(() => clipboardError = '读取剪贴板失败（${error.code}）');
    }
  }

  Widget field(
    String title,
    String value,
    ValueChanged<String> change, {
    bool secret = false,
    String? hint,
    TextInputType? keyboard,
  }) =>
      Padding(
        padding: const EdgeInsets.only(top: 10),
        child: TextFormField(
          key: ValueKey(title),
          initialValue: value,
          obscureText: secret,
          keyboardType: keyboard,
          autocorrect: false,
          enableSuggestions: false,
          decoration: InputDecoration(labelText: title, hintText: hint),
          onChanged: change,
        ),
      );

  @override
  Widget build(BuildContext context) {
    final proxies = result.proxies, errors = result.errors;
    final count = proxies.length + errors.length;
    final nodePrefix = prefix.trim();
    return AlertDialog(
      insetPadding: const EdgeInsets.symmetric(horizontal: 16, vertical: 16),
      scrollable: true,
      title: const Text('导入出口 IP'),
      content: SizedBox(
        width: 540,
        child:
            Column(crossAxisAlignment: CrossAxisAlignment.stretch, children: [
          Wrap(spacing: 8, children: [
            for (final mode in [false, true])
              ChoiceChip(
                label: Text(mode ? '单条表单' : '批量粘贴'),
                selected: mode == single,
                onSelected: (_) {
                  single = mode;
                  reparse();
                },
              ),
          ]),
          if (!single) ...[
            const SizedBox(height: 12),
            TextField(
                controller: batch,
                minLines: 3,
                maxLines: 6,
                autocorrect: false,
                enableSuggestions: false,
                decoration: const InputDecoration(
                    labelText: '代理列表',
                    hintText: '粘贴网页表格、host:port:user:pass 或 SOCKS5 链接'),
                onChanged: (_) {
                  clipboardError = null;
                  reparse();
                }),
            Align(
                alignment: Alignment.centerLeft,
                child: TextButton.icon(
                  onPressed: paste,
                  icon: const Icon(Icons.content_paste, size: 16),
                  label: const Text('粘贴剪贴板'),
                )),
            if (clipboardError != null)
              Text(clipboardError!,
                  style: Tokens.hint.copyWith(color: Tokens.warn)),
          ] else ...[
            field('代理地址 (IP/域名)', host, (v) {
              host = v;
              reparse();
            }),
            field('端口', port, (v) {
              port = v;
              reparse();
            }, keyboard: TextInputType.number),
            field('用户名 (选填)', user, (v) {
              user = v;
              reparse();
            }),
            field('密码 (选填)', pass, (v) {
              pass = v;
              reparse();
            }, secret: true),
            field('节点名称 (选填)', name, (v) {
              name = v;
              reparse();
            }),
          ],
          const SizedBox(height: 10),
          Text('已识别 ${proxies.length} 个节点 / ${errors.length} 行无法识别',
              style: Tokens.small),
          if (count > 0)
            SizedBox(
              height: count == 1
                  ? 64
                  : count == 2
                      ? 128
                      : 166,
              child: ListView.builder(
                  primary: false,
                  itemCount: count,
                  itemBuilder: (_, i) {
                    if (i < errors.length) {
                      final error = errors[i];
                      return ListTile(
                          dense: true,
                          contentPadding: EdgeInsets.zero,
                          leading: const Icon(Icons.error_outline,
                              color: Tokens.warn),
                          title: Text(single
                              ? error.reason
                              : '第 ${error.lineNumber} 行：${error.reason}'));
                    }
                    final p = proxies[i - errors.length];
                    return ListTile(
                        dense: true,
                        contentPadding: EdgeInsets.zero,
                        leading:
                            const Icon(Icons.dns_outlined, color: Tokens.cyan),
                        title: Text(nodePrefix.isEmpty
                            ? p.name
                            : '$nodePrefix ${p.name}'),
                        subtitle: Text(
                            '${p.endpoint} · ${p.username.isEmpty ? "无认证" : "账密认证"}'));
                  }),
            ),
          field('订阅组名称 (选填)', label, (v) => label = v, hint: '静态出口 IP'),
          field('节点前缀 (选填)', prefix, (v) => setState(() => prefix = v),
              hint: '[出口]'),
          const SizedBox(height: 12),
          const Text('建议导入后在「代理链」中设为落地出口节点，避免国内直连明文 SOCKS5。',
              style: Tokens.hint),
        ]),
      ),
      actions: [
        TextButton(
            onPressed: () => Navigator.pop(context), child: const Text('取消')),
        FilledButton(
            onPressed: proxies.isEmpty || errors.isNotEmpty
                ? null
                : () {
                    final SocksImportRequest request = (
                      source: proxies
                          .map((p) => p.toUri(prefix: prefix.trim()))
                          .join('\n'),
                      label: label.trim().isEmpty ? '静态出口 IP' : label.trim(),
                      count: proxies.length,
                    );
                    Navigator.pop(context, request);
                  },
            child: const Text('导入')),
      ],
    );
  }
}
