import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';
import 'package:flutter_test/flutter_test.dart';
import 'package:smartvpn_windows/main.dart';
import 'package:smartvpn_windows/stability_run.dart';

void main() {
  test('multiplier tokens and unknown historical routes', () {
    expect(inferredRate('日本 V1 x0.8'), 0.8);
    expect(inferredRate('台湾 ×1.5'), 1.5);
    expect(inferredRate('香港 2倍'), 2);
    expect(inferredRate('TX2'), 1);
    expect(inferredRate('HK x64node'), 1);
    final data = NodeUsage.aggregate([
      {'chain': 'JP → RN2', 'upload': 90, 'download': 10},
      {'chain': 'TW → RN2', 'upload': 11, 'download': 4},
      {'chain': 'JP → RN3', 'upload': 1, 'download': 2},
      {'chain': 'SmartVPN', 'upload': 7},
      {'chain': 'DIRECT', 'download': 12},
    ]);
    expect(data.first.name, 'JP');
    expect(data.first.bytes, 103);
    expect(data.first.exits, {'RN2', 'RN3'});
    expect(data.where((item) => item.editable).length, 2);
    expect(data.last.name, '未区分前置');
  });
  test('100 MB single body and sustained duplex count acknowledged bytes',
      () async {
    final server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
    addTearDown(() => server.close(force: true));
    int up = 0, down = 0;
    final requests = <int>[];
    server.listen((req) async {
      if (req.method == 'POST') {
        final size = await req.fold<int>(0, (n, block) => n + block.length);
        requests.add(size);
        up += size;
        req.response.contentLength = 0;
      } else {
        final n = int.parse(req.uri.queryParameters['bytes']!);
        req.response.contentLength = n;
        req.response.add(Uint8List(n));
        down += n;
      }
      await req.response.close();
    });
    for (final single in [true, false]) {
      final n = single ? 100000000 : 12500000;
      final run = StabilityRun(
          direction: single ? 'up' : 'both',
          bytes: n,
          port: 0,
          segmented: !single,
          retry: false,
          origin: 'http://127.0.0.1:${server.port}',
          observe: () async => {
                'session': 'one',
                'tun': {'up': up, 'down': down}
              },
          update: () {});
      await run.start();
      expect(run.clean, isTrue, reason: run.phase);
      expect(run.confirmedUp, n);
      expect(run.latency, isNotEmpty);
      expect(run.confirmedDown, single ? 0 : n);
      expect(run.upperBound, single ? n : 2 * n);
    }
    expect(requests, [100000000, 5000000, 5000000, 2500000]);
  });
  test(
      'one failure is visible after retry, direct transfers never count as verified',
      () async {
    final server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
    addTearDown(() => server.close(force: true));
    int hits = 0;
    server.listen((req) async {
      if (req.method == 'POST') {
        await req.drain<void>();
        hits++;
        if (hits == 1) req.response.statusCode = 503;
      } else {
        req.response.add([0]);
      }
      await req.response.close();
    });
    final run = StabilityRun(
        direction: 'up',
        bytes: 1000000,
        port: 0,
        segmented: false,
        retry: true,
        origin: 'http://127.0.0.1:${server.port}',
        observe: () async => {
              'session': 'stable',
              'direct': {'up': hits * 1000000}
            },
        update: () {});
    await run.start();
    expect(hits, 2);
    expect(run.retries, 1);
    expect(run.errors, 1);
    expect(run.complete, isTrue);
    expect(run.verified, isFalse);
    expect(run.direct, isTrue);
    expect(run.clean, isFalse);
  });
  test('cancellation closes a blocked request without retrying', () async {
    final server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
    addTearDown(() => server.close(force: true));
    final hit = Completer<void>();
    server.listen((req) {
      if (!hit.isCompleted) hit.complete();
    });
    final run = StabilityRun(
        direction: 'down',
        bytes: 1000000,
        port: 0,
        segmented: false,
        retry: true,
        origin: 'http://127.0.0.1:${server.port}',
        observe: () async => {'session': 'stable'},
        update: () {});
    final future = run.start();
    await hit.future.timeout(const Duration(seconds: 5));
    run.cancel();
    await future.timeout(const Duration(seconds: 2));
    expect(run.cancelled, isTrue);
    expect(run.complete, isFalse);
    expect(run.retries, 0);
  });
  test(
      'browser control is loopback only, single-use and validates source and tunnel counters',
      () async {
    final client = HttpClient()..findProxy = (_) => 'DIRECT';
    addTearDown(() => client.close(force: true));
    int amount = 0;
    final run = StabilityRun(
        direction: 'up',
        bytes: 10000000,
        port: 0,
        segmented: false,
        retry: false,
        observe: () async => {
              'session': 'stable',
              'tun': {'up': amount}
            },
        update: () {},
        openBrowser: (s) async {
          final uri = Uri.parse(s);
          expect(uri.host, '127.0.0.1');
          expect(uri.path, matches(r'^/[0-9a-f]{48}$'));
          final response = await (await client.getUrl(uri)).close();
          expect(response.headers.value('referrer-policy'), 'no-referrer');
          final doc = await utf8.decoder.bind(response).join();
          expect(doc, contains('goal=10000000,chunk=5000000'));
          expect(doc, isNot(contains('Bearer')));
          final other = await (await client.getUrl(uri)).close();
          expect(other.statusCode, 404);
          await other.drain<void>();
          for (final ok in [false, true]) {
            final update = await client.postUrl(Uri.parse('$s/status'));
            update.headers
                .set('Origin', ok ? uri.origin : 'https://invalid.test');
            final body = utf8.encode(jsonEncode({
              'seq': 1,
              'up': 10000000,
              'down': 0,
              'errors': 0,
              'retries': 0,
              'probeErrors': 0,
              'done': true
            }));
            update.contentLength = body.length;
            update.add(body);
            if (ok) amount = 10000000;
            final result = await update.close();
            expect(result.statusCode, ok ? 200 : 404);
            await result.drain<void>();
          }
        });
    await run.start();
    expect(run.clean, isTrue, reason: run.phase);
  });
}
