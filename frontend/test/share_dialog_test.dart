import 'dart:ui' as ui;

import 'package:flutter/material.dart';
import 'package:flutter/rendering.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:qr_flutter/qr_flutter.dart';
import 'package:smartvpn_windows/ui/share_dialog.dart';

void main() {
  testWidgets('Node configuration can be copied while QR uses a separate link',
      (tester) async {
    const uri = 'vless://fixture@example.invalid:443?security=tls#node';
    const yaml = 'proxies:\n- {name: fixture, type: vless}';
    const json = '{"proxies":[{"name":"fixture","type":"vless"}]}';
    var scanRequests = 0;
    String? clipboard;
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .setMockMethodCallHandler(SystemChannels.platform, (call) async {
      if (call.method == 'Clipboard.setData') {
        clipboard = (call.arguments as Map)['text'] as String;
      }
      return null;
    });
    await tester.pumpWidget(MaterialApp(
      home: ShareDialog(
        title: '分享节点',
        formats: const {'clash': 'Clash YAML', 'clash-json': 'Clash JSON'},
        initialFormat: 'clash',
        payload: (format) => format == 'clash' ? yaml : json,
        scanLink: () async {
          scanRequests++;
          return uri;
        },
      ),
    ));
    await tester.pumpAndSettle();
    expect(find.byType(QrImageView), findsOneWidget);
    await tester.tap(find.text('复制所选格式'));
    await tester.pumpAndSettle();
    expect(clipboard, yaml);
    await tester.tap(find.text('Clash YAML'));
    await tester.pumpAndSettle();
    await tester.tap(find.text('Clash JSON').last);
    await tester.pumpAndSettle();
    expect(find.byType(QrImageView), findsOneWidget);
    expect(scanRequests, 1);
    await tester.tap(find.text('复制所选格式'));
    await tester.pumpAndSettle();
    expect(clipboard, json);
  });

  testWidgets('Unsupported node QR leaves configuration copy available',
      (tester) async {
    await tester.pumpWidget(MaterialApp(
      home: ShareDialog(
        title: '分享节点',
        formats: const {'clash': 'Clash YAML'},
        initialFormat: 'clash',
        payload: (_) => 'proxies: []',
        scanLink: () async => throw const FormatException('协议不支持'),
      ),
    ));
    await tester.pumpAndSettle();
    expect(find.byType(QrImageView), findsNothing);
    expect(find.textContaining('无法生成导入二维码', findRichText: true), findsOneWidget);
    final copy = tester.widget<TextButton>(
      find.widgetWithText(TextButton, '复制所选格式'),
    );
    expect(copy.onPressed, isNotNull);
  });

  testWidgets('Changing format refreshes both the QR image and clipboard text',
      (tester) async {
    const original = 'https://example.invalid/id/sub';
    const clash = 'https://example.invalid/id/sub/clash';
    final boundary = GlobalKey();
    String? clipboard;
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .setMockMethodCallHandler(SystemChannels.platform, (call) async {
      if (call.method == 'Clipboard.setData') {
        clipboard = (call.arguments as Map)['text'] as String;
      }
      return null;
    });
    await tester.pumpWidget(RepaintBoundary(
      key: boundary,
      child: MaterialApp(
        home: ShareDialog(
          title: '分享 CFNext 订阅',
          formats: const {'original': '原始格式', 'clash': 'Clash YAML'},
          initialFormat: 'original',
          payload: (format) => format == 'original' ? original : clash,
        ),
      ),
    ));
    await tester.pumpAndSettle();
    Future<List<int>> qrPixels() async {
      final bounds = tester.getRect(find.byType(QrImageView));
      return (await tester.runAsync(() async {
          final rendered =
              boundary.currentContext!.findRenderObject() as RenderRepaintBoundary;
          final image = await rendered.toImage();
          try {
            final pixels = (await image.toByteData(format: ui.ImageByteFormat.rawRgba))!
                .buffer.asUint8List();
            final left = bounds.left.floor();
            final top = bounds.top.floor();
            final width = bounds.width.floor();
            final height = bounds.height.floor();
            return [
              for (var y = 0; y < height; y++)
                ...pixels.sublist(4 * ((top + y) * image.width + left),
                    4 * ((top + y) * image.width + left + width)),
            ];
          } finally {
            image.dispose();
          }
        }))!;
    }
    final initial = await qrPixels();
    await tester.tap(find.text('复制'));
    await tester.pumpAndSettle();
    expect(clipboard, original);
    await tester.tap(find.text('原始格式'));
    await tester.pumpAndSettle();
    await tester.tap(find.text('Clash YAML').last);
    await tester.pumpAndSettle();
    final changed = await qrPixels();
    expect(changed, isNot(equals(initial)));
    await tester.tap(find.text('复制'));
    await tester.pumpAndSettle();
    expect(clipboard, clash);
  });
}
