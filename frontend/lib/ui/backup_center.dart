import 'dart:io';
import 'dart:math' as math;

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';

typedef ConfigRequest = Future<Map<String, dynamic>>
    Function(String method, String route, {Map<String, dynamic>? body});

enum BackupAction {
  export('导出备份', Icons.file_upload_outlined, '用独立口令加密，保存到自选位置'),
  file('恢复备份', Icons.file_download_outlined, '从 .svpn 文件预览并恢复'),
  legacy('Root 迁移 dev.50', Icons.phone_android, '仅并行版可用 · 只读旧应用配置'),
  rollback('回滚上一次恢复', Icons.restore, '使用上一次恢复时的口令');

  const BackupAction(this.title, this.icon, this.detail);
  final String title;
  final IconData icon;
  final String detail;
}

class BackupFiles {
  const BackupFiles();
  static const _android = MethodChannel('smartvpn/host');
  static const _windows = MethodChannel('smartvpn/lifecycle');
  static const _max = 40 * 1024 * 1024;
  static const _header = 'SmartVPN-Backup-1.';

  Future<bool> parallel() async =>
      Platform.isAndroid &&
      await _android.invokeMethod<bool>('parallelBuild') == true;

  Future<void> protect(bool private) async {
    if (Platform.isAndroid) {
      await _android.invokeMethod<void>('privateTransfer', private);
    }
  }

  Future<String?> read({required bool legacy}) async {
    if (Platform.isAndroid) {
      return _android
          .invokeMethod<String>(legacy ? 'readDev50' : 'openEncryptedBackup');
    }
    if (legacy) throw const FormatException('Root 迁移只适用于 Android 并行版');
    final path = await _windows.invokeMethod<String>('openBackupPath');
    if (path == null) return null;
    final file = File(path);
    if (await file.length() > _max) throw const FormatException('文件超过容量上限');
    final data = (await file.readAsString()).trim();
    if (!data.startsWith(_header)) {
      throw const FormatException('请选择 SmartVPN 加密备份');
    }
    return data;
  }

  Future<bool> save(String data) async {
    if (!data.startsWith(_header)) throw const FormatException('加密备份格式无效');
    if (Platform.isAndroid) {
      return await _android.invokeMethod<bool>('saveEncryptedBackup', data) ==
          true;
    }
    final path = await _windows.invokeMethod<String>('saveBackupPath');
    if (path == null) return false;
    final tmp = File('$path.${math.Random.secure().nextInt(1 << 31)}.tmp');
    await tmp.create(exclusive: true);
    try {
      await tmp.writeAsString(data, flush: true);
      if (await tmp.readAsString() != data) {
        throw const FormatException('写入校验失败');
      }
      await tmp.rename(path);
      return true;
    } finally {
      if (await tmp.exists()) await tmp.delete();
    }
  }
}

class BackupCenter extends StatefulWidget {
  const BackupCenter(
      {super.key,
      required this.request,
      required this.connected,
      this.files = const BackupFiles()});
  final ConfigRequest request;
  final BackupFiles files;
  final bool connected;
  @override
  State<BackupCenter> createState() => _BackupCenterState();
}

class _BackupCenterState extends State<BackupCenter> {
  final password = TextEditingController();
  final confirm = TextEditingController();
  final links = <String, TextEditingController>{};
  final scroll = ScrollController();
  bool parallel = false;
  bool busy = false;
  bool show = false;
  bool acceptCache = false;
  bool accepted = false;
  String? error;
  String? document;
  BackupAction? action;
  Map<String, dynamic>? preview;
  List<dynamic> get missing => preview?['missing'] as List? ?? const [];
  bool get legacy => action == BackupAction.legacy;
  bool get creating => legacy || action == BackupAction.export;

  @override
  void initState() {
    super.initState();
    widget.files.protect(true).catchError((_) {});
    widget.files.parallel().then((value) {
      if (mounted) setState(() => parallel = value);
    }).catchError((_) {});
  }

  void clearSecrets() {
    for (final controller in links.values) {
      controller.dispose();
    }
    links.clear();
    password.clear();
    confirm.clear();
    document = null;
    preview = null;
    error = null;
    accepted = acceptCache = show = false;
  }

  @override
  void dispose() {
    widget.files.protect(false).catchError((_) {});
    scroll.dispose();
    clearSecrets();
    password.dispose();
    confirm.dispose();
    super.dispose();
  }

  void moveToStart() {
    if (scroll.hasClients) scroll.jumpTo(0);
  }

  String describe(Object e) {
    if (e is FileSystemException) return '无法读写所选文件，请检查空间和访问权限';
    if (e is PlatformException) return e.message ?? '系统操作失败';
    if (e is FormatException) return e.message;
    if (e is MissingPluginException) return '当前程序不支持此操作，请完整更新安装包';
    final message = e.toString().replaceFirst('Exception: ', '').trim();
    return message.contains('://') || message.length > 160
        ? '配置处理失败，请检查备份文件和口令'
        : message;
  }

  Future<void> proceed() async {
    if (busy || action == null) return;
    final selected = action!;
    if (password.text.trim().runes.length < 10) {
      setState(() => error = '请使用至少 10 个字符的备份口令');
      return;
    }
    if (creating && confirm.text != password.text) {
      setState(() => error = '两次输入的口令不一致');
      return;
    }
    setState(() {
      busy = true;
      error = null;
    });
    try {
      final request = <String, dynamic>{
        'password': password.text,
        'source': selected.name
      };
      if (selected == BackupAction.export) {
        final response =
            await widget.request('POST', '/api/backup/export', body: request);
        if (!mounted) return;
        final saved = await widget.files.save(response['data'] as String);
        if (saved && mounted) Navigator.of(context).pop('export');
        return;
      }
      if (preview == null && selected != BackupAction.rollback) {
        final data = await widget.files.read(legacy: legacy);
        if (!mounted || data == null) return;
        document = data;
      }
      if (document != null) request['data'] = document;
      if (preview == null) {
        final value =
            await widget.request('POST', '/api/backup/preview', body: request);
        if (!mounted) return;
        if (value['review'] is! String) {
          throw const FormatException('预览失败，请检查后端版本');
        }
        setState(() {
          show = false;
          preview = value;
          for (final row in missing) {
            links[row['id'] as String] = TextEditingController();
          }
        });
        moveToStart();
      } else {
        if (!accepted) return;
        if (!acceptCache && links.values.any((c) => c.text.trim().isEmpty)) {
          throw const FormatException('请补回所有订阅链接，或明确选择仅保留缓存');
        }
        request['review'] = preview!['review'];
        request['links'] = links.map((k, v) => MapEntry(k, v.text.trim()));
        request['allowMissing'] = acceptCache;
        final result =
            await widget.request('POST', '/api/backup/restore', body: request);
        if (result['ok'] != true) throw const FormatException('恢复未完成，请核对本地服务');
        if (mounted) Navigator.of(context).pop(selected.name);
      }
    } catch (e) {
      if (mounted) setState(() => error = describe(e));
    } finally {
      if (mounted) setState(() => busy = false);
    }
  }

  Widget field(TextEditingController controller, String label,
          {bool reveal = false}) =>
      Padding(
          padding: const EdgeInsets.only(top: 14),
          child: TextField(
              controller: controller,
              enabled: !busy,
              obscureText: !reveal || !show,
              autocorrect: false,
              enableSuggestions: false,
              enableIMEPersonalizedLearning: false,
              decoration: InputDecoration(
                  labelText: label,
                  border: const OutlineInputBorder(),
                  suffixIcon: reveal
                      ? IconButton(
                          tooltip: show ? '隐藏口令' : '显示口令',
                          icon: Icon(
                              show ? Icons.visibility_off : Icons.visibility),
                          onPressed: () => setState(() => show = !show))
                      : null)));

  List<Widget> home() => [
        const Text('备份包含订阅、节点、代理链、分流与选路设置。不会导出日志、用量历史或系统 VPN 授权。'),
        const SizedBox(height: 12),
        for (final a in BackupAction.values)
          if (a != BackupAction.legacy || parallel)
            ListTile(
                contentPadding: EdgeInsets.zero,
                leading: Icon(a.icon),
                trailing: const Icon(Icons.chevron_right),
                title: Text(a.title),
                subtitle: Text(a.detail),
                enabled: !widget.connected || a == BackupAction.export,
                onTap: () {
                  moveToStart();
                  setState(() => action = a);
                }),
        if (widget.connected) const Text('恢复、迁移和回滚前请先断开当前连接。'),
      ];

  List<Widget> input() => [
        if (legacy) ...[
          const Text(
              '继续后将向系统申请 Root，只读取本机 dev.50 的配置。不会停止、卸载或写入旧应用。旧版请先断开 VPN。'),
          const SizedBox(height: 10),
          const Text('旧密钥不能带到并行版。请在旧版「分享订阅」中保留原始链接，稍后按原记录补回。'),
          const SizedBox(height: 10),
        ],
        Text(switch (action!) {
          BackupAction.export => '设置独立备份口令并妥善保管。口令丢失后无法恢复备份。',
          BackupAction.legacy => '设置回滚口令，用于保护并行版恢复前的配置。',
          BackupAction.file => '输入导出时设置的口令，再选择 .svpn 文件。预览不会修改配置。',
          BackupAction.rollback => '输入上一次恢复或迁移时使用的口令，预览恢复前的本机配置。',
        }),
        field(password, creating ? '设置口令（至少 10 个字符）' : '备份口令', reveal: true),
        if (creating) field(confirm, '再次输入口令'),
      ];

  List<Widget> review() {
    final p = preview!;
    final created = (p['created'] as num?)?.toInt() ?? 0;
    return [
      Text(
          '来源  ${p['source']}${created > 0 ? '  ·  ${DateTime.fromMillisecondsSinceEpoch(created * 1000).toLocal().toString().split('.').first}' : ''}'),
      const SizedBox(height: 12),
      Text(
          '订阅 ${p['subscriptions']}   缓存节点 ${p['cached']}   手动节点 ${p['manual']}'),
      Text('代理链 ${p['chains']}   应用分组 ${p['groups']}   网站规则 ${p['sites']}'),
      if (p['allowLan'] == true) const Text('备份已启用局域网共享，请核对。'),
      if (p['crossPlatform'] == true) const Text('跨平台恢复后，请核对应用分组、系统连接模式和地区验证。'),
      if ((p['unknown'] as num? ?? 0) > 0)
        Text('有 ${p['unknown']} 个代理链节点引用不在当前缓存内，请在恢复后核对。'),
      if (legacy) const Text('dev.50 没有智能选路设置。恢复后请在「线路」中选择固定出口和稳定优先。'),
      if (missing.isNotEmpty) ...[
        const Divider(height: 24),
        const Text('补回订阅原始链接', style: TextStyle(fontWeight: FontWeight.w600)),
        Text(p['merged'] == true ? '将恢复合并模式。' : '将保留原订阅标识和主源选择。'),
        for (final row in missing)
          field(links[row['id']]!, '${row['index']} · ${row['label']}'),
        if (Platform.isAndroid || legacy)
          CheckboxListTile(
              contentPadding: EdgeInsets.zero,
              value: acceptCache,
              onChanged:
                  busy ? null : (v) => setState(() => acceptCache = v == true),
              title: const Text('未补链接的订阅只保留缓存，暂停自动合并')),
      ],
      const Divider(height: 24),
      const Text('将替换本机配置。当前配置会自动生成一份加密回滚副本，使用本次口令。仅保留上一次副本。'),
      CheckboxListTile(
          contentPadding: EdgeInsets.zero,
          value: accepted,
          title: const Text('已核对预览，确认替换当前配置'),
          onChanged: busy ? null : (v) => setState(() => accepted = v == true)),
    ];
  }

  @override
  Widget build(BuildContext context) {
    return PopScope(
        canPop: !busy,
        child: AlertDialog(
          insetPadding:
              const EdgeInsets.symmetric(horizontal: 16, vertical: 24),
          title: Text(preview != null ? '恢复预览' : action?.title ?? '备份与迁移'),
          content: SizedBox(
              width: 490,
              child: SingleChildScrollView(
                  controller: scroll,
                  child: Column(
                      mainAxisSize: MainAxisSize.min,
                      crossAxisAlignment: CrossAxisAlignment.stretch,
                      children: action == null
                          ? home()
                          : preview != null
                              ? review()
                              : input()))),
          actions: [
            if (error != null)
              SizedBox(
                  width: 478,
                  child: Text(error!,
                      style: TextStyle(
                          color: Theme.of(context).colorScheme.error))),
            if (busy)
              const SizedBox(
                  width: 25,
                  height: 25,
                  child: CircularProgressIndicator(strokeWidth: 2)),
            TextButton(
                onPressed: busy
                    ? null
                    : () {
                        if (action == null) {
                          Navigator.pop(context);
                          return;
                        }
                        moveToStart();
                        setState(() {
                          clearSecrets();
                          action = null;
                        });
                      },
                child: Text(action == null ? '关闭' : '返回')),
            if (action != null)
              FilledButton(
                  onPressed:
                      busy || (preview != null && !accepted) ? null : proceed,
                  child: Text(preview != null
                      ? '确认恢复'
                      : switch (action!) {
                          BackupAction.export => '加密并保存',
                          BackupAction.file => '选择文件并预览',
                          BackupAction.rollback => '预览回滚',
                          BackupAction.legacy => '授权只读并预览',
                        })),
          ],
        ));
  }
}
