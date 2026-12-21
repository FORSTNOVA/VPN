import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:smartvpn_windows/ui/backup_center.dart';

class _Files extends BackupFiles {
  _Files(this.isParallel);
  final bool isParallel;
  bool saved = false;
  bool readOld = false;
  bool protected = false;
  @override
  Future<void> protect(bool v) async {
    protected = v;
  }

  @override
  Future<bool> parallel() async => isParallel;
  @override
  Future<String?> read({required bool legacy}) async {
    readOld = legacy;
    return legacy ? 'mock-state' : 'SmartVPN-Backup-1.mock';
  }

  @override
  Future<bool> save(String data) async {
    saved = data == 'SmartVPN-Backup-1.output';
    return saved;
  }
}

void main() {
  const secret = 'correct test password';
  late _Files files;
  late List<String> requests;
  Map<String, dynamic>? restored;
  String? outcome;
  Future<void> open(WidgetTester t,
      {bool parallel = false, bool online = false}) async {
    files = _Files(parallel);
    requests = [];
    restored = null;
    outcome = null;
    await t.binding.setSurfaceSize(const Size(380, 760));
    addTearDown(() => t.binding.setSurfaceSize(null));
    await t.pumpWidget(MaterialApp(
        home: Scaffold(
            body: Builder(
                builder: (context) => TextButton(
                    onPressed: () async {
                      outcome = await showDialog<String>(
                          context: context,
                          builder: (_) => BackupCenter(
                              connected: online,
                              files: files,
                              request: (method, route, {body}) async {
                                expect(method, 'POST');
                                expect(body!['password'], secret);
                                requests.add(route);
                                if (route.endsWith('/export')) {
                                  return {'data': 'SmartVPN-Backup-1.output'};
                                }
                                if (route.endsWith('/preview')) {
                                  return {
                                    'review': 'r1',
                                    'source': 'dev.50',
                                    'subscriptions': 1,
                                    'manual': 2,
                                    'cached': 3,
                                    'chains': 1,
                                    'groups': 0,
                                    'sites': 1,
                                    'unknown': 0,
                                    'created': 0,
                                    'missing': body['source'] == 'legacy'
                                        ? [
                                            {
                                              'id': 'keep',
                                              'index': 1,
                                              'label': 'demo'
                                            }
                                          ]
                                        : []
                                  };
                                }
                                restored = body;
                                return {'ok': true};
                              }));
                    },
                    child: const Text('Open'))))));
    await t.tap(find.text('Open'));
    await t.pumpAndSettle();
  }

  Future<void> tap(WidgetTester t, String name) async {
    final target = find.text(name);
    await t.ensureVisible(target);
    await t.pumpAndSettle();
    await t.tap(target);
    await t.pumpAndSettle();
  }

  testWidgets(
      'normal package hides root and connected sessions block replacement',
      (t) async {
    await open(t, online: true);
    expect(find.text('Root 迁移 dev.50'), findsNothing);
    expect(t.widget<ListTile>(find.widgetWithText(ListTile, '恢复备份')).enabled,
        isFalse);
    expect(t.widget<ListTile>(find.widgetWithText(ListTile, '导出备份')).enabled,
        isTrue);
  });
  testWidgets('secret confirmation precedes exporting encrypted text',
      (t) async {
    await open(t);
    await tap(t, '导出备份');
    await t.enterText(find.byType(TextField).first, secret);
    await tap(t, '加密并保存');
    expect(requests, isEmpty);
    await t.enterText(find.byType(TextField).last, secret);
    await tap(t, '加密并保存');
    expect(files.saved, isTrue);
    expect(outcome, 'export');
    expect(files.protected, isFalse);
  });
  testWidgets(
      'root is explicit, read only until confirmation, missing link keeps id',
      (t) async {
    await open(t, parallel: true);
    await tap(t, 'Root 迁移 dev.50');
    expect(files.readOld, isFalse);
    for (final field in [
      find.byType(TextField).first,
      find.byType(TextField).last
    ]) {
      await t.enterText(field, secret);
    }
    await tap(t, '授权只读并预览');
    expect(files.readOld, isTrue);
    expect(requests, ['/api/backup/preview']);
    expect(
        t
            .widget<FilledButton>(find.widgetWithText(FilledButton, '确认恢复'))
            .onPressed,
        isNull);
    await tap(t, '已核对预览，确认替换当前配置');
    await tap(t, '确认恢复');
    expect(restored, isNull);
    await t.enterText(find.byType(TextField), 'https://example.invalid/source');
    await tap(t, '确认恢复');
    expect(outcome, 'legacy');
    expect(restored?['links'], {'keep': 'https://example.invalid/source'});
    expect(restored?['data'], 'mock-state');
    expect(restored?['review'], 'r1');
  });
  testWidgets('rollback confirmation never carries a source file', (t) async {
    await open(t);
    await tap(t, '回滚上一次恢复');
    await t.enterText(find.byType(TextField), secret);
    await tap(t, '预览回滚');
    await tap(t, '已核对预览，确认替换当前配置');
    await tap(t, '确认恢复');
    expect(outcome, 'rollback');
    expect(restored?.containsKey('data'), isFalse);
  });
}
