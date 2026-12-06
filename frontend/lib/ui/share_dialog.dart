import 'dart:async';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:qr_flutter/qr_flutter.dart';

class ShareDialog extends StatefulWidget {
  const ShareDialog({
    super.key,
    required this.title,
    required this.formats,
    required this.initialFormat,
    required this.payload,
    this.scanLink,
  });

  final String title;
  final Map<String, String> formats;
  final String initialFormat;
  final FutureOr<String> Function(String format) payload;
  final Future<String> Function()? scanLink;

  @override
  State<ShareDialog> createState() => _ShareDialogState();
}

class _ShareDialogState extends State<ShareDialog> {
  late String format = widget.initialFormat;
  late Future<String> value = Future.sync(() => widget.payload(format));
  late final scanValue = widget.scanLink?.call();
  String status = '';

  Future<void> copy(String text) async {
    try {
      await Clipboard.setData(ClipboardData(text: text));
      if (mounted) setState(() => status = '已复制');
    } on PlatformException catch (error) {
      if (mounted) setState(() => status = '复制失败：${error.message ?? error.code}');
    }
  }

  Widget qr(AsyncSnapshot<String> snapshot) {
    if (snapshot.hasError) {
      final error = snapshot.error.toString().replaceFirst('Exception: ', '');
      return SelectableText('无法生成导入二维码\n$error');
    }
    final text = snapshot.data;
    if (text == null) return const CircularProgressIndicator();
    return QrImageView(
      data: text,
      size: 286,
      padding: const EdgeInsets.all(16),
      backgroundColor: Colors.white,
      errorCorrectionLevel: QrErrorCorrectLevel.L,
      semanticsLabel: '导入二维码',
      errorStateBuilder: (_, __) =>
          const Text('链接太长，无法生成导入二维码'),
    );
  }

  @override
  Widget build(BuildContext context) => FutureBuilder<String>(
        key: ValueKey(format),
        future: value,
        builder: (context, snapshot) {
          final text = snapshot.data;
          return AlertDialog(
            title: Text(widget.title),
            content: SizedBox(
              width: 304,
              child: SingleChildScrollView(
                child: Column(
                  mainAxisSize: MainAxisSize.min,
                  children: [
                    if (widget.formats.length > 1)
                      DropdownButton<String>(
                        value: format,
                        isExpanded: true,
                        items: [
                          for (final entry in widget.formats.entries)
                            DropdownMenuItem(
                              value: entry.key,
                              child: Text(entry.value),
                            ),
                        ],
                        onChanged: (selected) => setState(() {
                          format = selected!;
                          status = '';
                          value = Future.sync(() => widget.payload(format));
                        }),
                      ),
                    if (scanValue case final Future<String> link) ...[
                      const Text('扫码导入 · 协议链接'),
                      FutureBuilder<String>(future: link, builder: (_, state) => qr(state)),
                      if (snapshot.hasError)
                        SelectableText(
                            snapshot.error.toString().replaceFirst('Exception: ', '')),
                    ] else
                      qr(snapshot),
                    if (status.isNotEmpty) Text(status),
                  ],
                ),
              ),
            ),
            actions: [
              TextButton(
                onPressed: text == null ? null : () => copy(text),
                child: Text(scanValue == null ? '复制' : '复制所选格式'),
              ),
              TextButton(
                onPressed: () => Navigator.pop(context),
                child: const Text('关闭'),
              ),
            ],
          );
        },
      );
}
