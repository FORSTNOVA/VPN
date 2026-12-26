import 'package:flutter_test/flutter_test.dart';
import 'package:smartvpn_windows/models.dart';

void main() {
  const counts = {
    'passed': 0,
    'nameMismatch': 0,
    'expired': 0,
    'noReply': 0,
    'timeout': 0,
    'other': 0,
  };
  test('no traffic creates no synthetic observations', () {
    expect(transportDiagnostics({}, {}), isEmpty);
    expect(
        transportDiagnostics({
          'datagrams': {'sent': 0, 'errors': 0, 'h3': counts}
        }, {
          'quic': {
            'ipv4': 0,
            'ipv6': 0,
            'v4': counts,
            'v6': counts,
            'edge486': counts
          }
        }),
        isEmpty);
  });

  test('datagram replies do not imply validated QUIC', () {
    final rows = transportDiagnostics({
      'datagrams': {
        'sent': 5,
        'replied': 3,
        'errors': 1,
        'idleNoReply': 1,
        'lastReplyMs': 61,
        'h3': {...counts, 'noReply': 1, 'timeout': 1},
      }
    }, {
      'quic': {
        'ipv4': 14,
        'ipv6': 3,
        'hits': 17,
        'v4': {...counts, 'passed': 14, 'expired': 3},
        'v6': {...counts, 'passed': 3},
        'edge486': {...counts, 'nameMismatch': 4},
        'unverified': 1,
        'aaaaQueries': 4,
        'noAaaa': 1,
        'aaaaErrors': 0,
      },
      'rawUdp': 5,
      'protectedUdp': 2,
    });
    final text = rows.join('\n');
    for (final message in [
      'IPv4 14 次',
      'IPv6 3 次',
      '命中缓存 17 次',
      '证书过期 3',
      'UDP/486 独立探测  ·  证书名称不符 4',
      '保留应用原来的 UDP 目标',
      '额外 AAAA 查询 4 次',
      '收紧分流 2 条',
      '有回包 3 条',
      '无回包 1  ·  握手超时 1',
      '首包往返 61 ms',
    ]) {
      expect(text, contains(message));
    }
    expect(text, isNot(contains('null')));
  });

  test('TCP results never imply QUIC or TLS verification', () {
    const blank = {'ipv4': 0, 'ipv6': 0, 'slow': 0, 'failed': 0};
    expect(transportDiagnostics({}, {'videoTcp': blank}), isEmpty);
    final text = transportDiagnostics({}, {
      'videoTcp': {
        'ipv4': 12,
        'ipv6': 3,
        'slow': 7,
        'races': 4,
        'failed': 1,
        'aaaaQueries': 5,
        'aaaaHits': 2,
        'noAaaa': 1,
        'aaaaErrors': 1,
        'policyLimited': 1,
        'capacityLimited': 1,
        'alternateErrors': 2
      }
    }).join('\n');
    for (final marker in [
      'TCP 建连',
      'IPv4 12 次',
      'IPv6 3 次',
      '失败 1 次',
      '200 ms 共 7 次',
      'IPv6 参与 4 次',
      'AAAA 查询 5 次',
      '缓存命中 2 次',
      '无记录 1 次',
      '查询失败 1 次',
      '规则限制了 1 次',
      '达到上限 1 次',
      '出现 2 次错误'
    ]) {
      expect(text, contains(marker));
    }
    for (final s in ['null', 'QUIC', '证书']) {
      expect(text, isNot(contains(s)));
    }
  });
}
