import 'package:flutter_test/flutter_test.dart';
import 'package:smartvpn_windows/ui/probe_book.dart';

void main() {
  const node = ['test'];
  const primary = 'https://cp.cloudflare.com/generate_204';
  const alternate = 'https://www.gstatic.com/generate_204';
  const retry = {
    'primaryTarget': primary,
    'primaryError': '403',
    'primaryFailureStage': '首次 HTTP 请求',
    'target': alternate,
  };

  ProbeBook restored(Map<String, dynamic> result, {List<String> hops = node}) {
    return ProbeBook((_) => throw StateError('unexpected request'))
      ..restore([
        {'measured': 1, 'hops': hops, ...result},
      ]);
  }

  test(
      'first HTTP success survives a failed reuse without an invented warm time',
      () {
    final book = restored({
      'target': primary,
      'delay': 230,
      'warmDelay': null,
      'warmError': 'remote closed',
      'failureStage': '复用连接请求',
    });
    expect(book.label(node), '首次 230 ms · 连接复用失败');
    expect(book.detail(node), contains('remote closed'));
    expect(book.detail(node), isNot(contains('未通过')));
  });

  test('a successful retry identifies the actual endpoint and first error', () {
    final book = restored({...retry, 'delay': 124, 'warmDelay': 45});
    expect(book.label(node), '备用站 · 首次 124 ms · 连接后 45 ms');
    final detail = book.detail(node);
    expect(detail, contains(primary));
    expect(detail, contains('403'));
    expect(detail, contains(alternate));
  });

  test('two failed endpoints do not pass the node as an exit', () {
    final book =
        restored({...retry, 'error': 'TLS error', 'failureStage': 'TLS 握手'});
    expect(book.label(node), contains('两个测速站均未通过'));
    expect(book.detail(node), contains('TLS error'));
    expect(book.detail(node), contains('接通下一跳'));
    expect(book.label(node), isNot(contains(' ms')));
  });

  test('old records and full-chain errors retain their meaning', () {
    expect(restored({'delay': 45, 'warmDelay': 12}).label(node),
        '首次 45 ms · 连接后 12 ms');
    const path = ['first', 'last'];
    final book =
        restored({'error': 'timeout', 'failureStage': '建立代理连接'}, hops: path);
    expect(book.label(path), '未通过（建立代理连接）');
    expect(book.detail(path), isNot(contains('接通下一跳')));
  });
}
