import 'package:flutter/material.dart';

typedef PlatformRequest = Future<Map<String, dynamic>> Function(
    Map<String, dynamic> body);

class PlatformCheckButton extends StatelessWidget {
  const PlatformCheckButton(
      {super.key,
      required this.hops,
      required this.request,
      this.backups = const {},
      this.sessions = const {}});
  final List<String> hops;
  final Map<String, List<String>> backups;
  final Map<String, String> sessions;
  final PlatformRequest request;

  Future<void> _open(BuildContext context) async {
    final path = List.of(hops);
    final body = <String, dynamic>{
      'hops': path,
      'backups': {for (final e in backups.entries) e.key: List.of(e.value)},
      'sessions': Map.of(sessions),
    };
    late final Future<List<String>> result = request(body).then((body) {
      return (body['results'] as List).map<String>((row) {
        final status = switch (row['status']) {
          'reachable' => '页面可达',
          'region_blocked' => '地区受限',
          'login_required' => '需要登录',
          'auth_required' => '接口可达 · 需要密钥',
          'challenge' => '需要验证',
          'unknown' => '无法判断',
          'network_error' => '连接失败',
          _ => throw FormatException('未知的平台检测状态：${row["status"]}'),
        };
        final region = row['region'] as String?;
        return '${row["platform"] as String} · $status${region == null ? "" : " · $region"}\n${row["detail"] as String}';
      }).toList();
    });
    await showDialog<void>(
        context: context,
        builder: (context) => AlertDialog(
              title: const Text('平台可用性检测'),
              content: SingleChildScrollView(
                  child: Column(
                      mainAxisSize: MainAxisSize.min,
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                    Text(path.join(' → ')),
                    if (backups.values.any((members) => members.isNotEmpty))
                      const Text('含候选节点，各平台请求可能选中不同线路。'),
                    const SizedBox(height: 12),
                    FutureBuilder<List<String>>(
                        future: result,
                        builder: (_, snapshot) {
                          if (snapshot.hasError) {
                            return SelectableText('检测失败：${snapshot.error}');
                          }
                          if (!snapshot.hasData) return const Text('正在检测平台…');
                          return Column(
                            crossAxisAlignment: CrossAxisAlignment.start,
                            children: [
                              for (final line in snapshot.data!)
                                Padding(
                                  padding: const EdgeInsets.only(bottom: 12),
                                  child: SelectableText(line),
                                ),
                            ],
                          );
                        }),
                  ])),
              actions: [
                TextButton(
                    onPressed: () => Navigator.pop(context),
                    child: const Text('关闭'))
              ],
            ));
  }

  @override
  Widget build(BuildContext context) =>
      TextButton(onPressed: () => _open(context), child: const Text('平台可用性检测'));
}
