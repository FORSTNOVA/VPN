import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:math';
import 'dart:typed_data';

/// Bounded transfer test, independent of the Flutter widget lifecycle.
class StabilityRun {
  StabilityRun(
      {required this.direction,
      required this.bytes,
      required this.port,
      required this.segmented,
      required this.retry,
      required this.observe,
      required this.update,
      this.openBrowser,
      this.origin = 'https://speed.cloudflare.com'});
  final String direction, origin;
  final int bytes, port;
  final bool segmented, retry;
  final Future<Map<String, dynamic>> Function() observe;
  final Future<void> Function(String)? openBrowser;
  void Function() update;
  bool get system => port == 0;
  bool get browser => openBrowser != null;
  bool get uploading => direction != 'down';
  bool get downloading => direction != 'up';
  int get planned => bytes * (direction == 'both' ? 2 : 1);
  int get chunkSize => segmented || browser ? min(bytes, 5000000) : bytes;
  int get upperBound =>
      planned + (retry ? chunkSize * (direction == 'both' ? 2 : 1) : 0);
  int up = 0,
      down = 0,
      confirmedUp = 0,
      confirmedDown = 0,
      errors = 0,
      retries = 0,
      interruptions = 0,
      probeErrors = 0;
  final latency = <int>[];
  final clock = Stopwatch();
  bool cancelled = false, finished = false, started = false;
  bool get running => started && !finished;
  String? failure;
  String phase = '准备';
  final Map<String, dynamic> _initial = {}, _latest = {};
  final Set<HttpClient> _clients = {};
  HttpServer? _server;
  Timer? _poller;
  bool _checking = false, _pinging = false, _failedCheck = false;
  int _lastActivity = 0, _lastCheck = 0, _lastPing = -3000;
  final _end = Completer<void>();
  int get elapsed => clock.elapsedMilliseconds;
  int get p95 {
    if (latency.isEmpty) return 0;
    final sorted = List.of(latency)..sort();
    return sorted[(sorted.length * 0.95).ceil() - 1];
  }

  int _delta(String route, String key) {
    int read(Map m) => ((m[route] as Map?)?[key] as num?)?.toInt() ?? 0;
    return max(0, read(_latest) - read(_initial));
  }

  int get observedUp => _delta(system ? 'tun' : 'proxy', 'up');
  int get observedDown => _delta(system ? 'tun' : 'proxy', 'down');
  bool get direct => _delta('direct', 'up') + _delta('direct', 'down') > 0;
  bool get verified =>
      _initial['session'] != null &&
      _initial['session'] == _latest['session'] &&
      (!uploading || observedUp >= bytes * 0.90) &&
      (!downloading || observedDown >= bytes * 0.90);
  bool get complete =>
      (!uploading || confirmedUp == bytes) &&
      (!downloading || confirmedDown == bytes);
  bool get clean =>
      finished &&
      !cancelled &&
      failure == null &&
      complete &&
      verified &&
      errors + interruptions + probeErrors == 0;
  double get progress => ((up + down) / planned).clamp(0.0, 1.0);
  void _notify() {
    if (!finished) update();
  }

  void _activity() {
    _lastActivity = elapsed;
  }

  void _stop([String? reason]) {
    if (finished || _end.isCompleted) return;
    failure ??= reason;
    if (reason != null) interruptions++;
    for (final c in _clients.toList()) {
      c.close(force: true);
    }
    _end.complete();
  }

  void cancel() {
    if (running && !_end.isCompleted) {
      cancelled = true;
      _stop();
    }
  }

  Future<void> _inspect() async {
    if (_checking || finished) return;
    _checking = true;
    try {
      final sample = await observe().timeout(const Duration(seconds: 4));
      if (finished) return;
      if (sample['session'] != _initial['session'] ||
          sample['disconnected'] == true) {
        _stop('隧道已断开或服务已重建');
      } else {
        _latest
          ..clear()
          ..addAll(sample);
        _failedCheck = false;
      }
    } catch (_) {
      if (_failedCheck) {
        _stop('本地服务连续两次未响应');
      }
      _failedCheck = true;
    } finally {
      _checking = false;
    }
  }

  Future<void> start() async {
    if (started) throw StateError('test already started');
    started = true;
    clock.start();
    try {
      if (bytes <= 0 ||
          bytes > 1024000000 ||
          !const {'up', 'down', 'both'}.contains(direction) ||
          port < 0 ||
          port > 65535 ||
          browser && !system) {
        throw ArgumentError('invalid test parameters');
      }
      _initial.addAll(await observe().timeout(const Duration(seconds: 5)));
      if (_initial['session'] == null) throw const HttpException('VPN 未连接');
      if (_end.isCompleted) return;
      _latest.addAll(_initial);
      phase = browser ? '等待浏览器打开本机页面' : '传输中';
      _activity();
      _poller = Timer.periodic(const Duration(milliseconds: 350), (_) {
        if (_end.isCompleted) return;
        if (elapsed - _lastCheck >= 1500) {
          _lastCheck = elapsed;
          unawaited(_inspect());
        }
        if (!browser && elapsed - _lastPing >= 2000 && !_pinging) {
          _lastPing = elapsed;
          unawaited(_ping());
        }
        if (elapsed - _lastActivity > 45000 || elapsed > 1800000) {
          _stop('传输超时或浏览器已离开');
        }
        _notify();
      });
      if (browser) {
        await _serve();
      } else {
        _lastPing = elapsed;
        unawaited(Future.wait([
          _ping(),
          if (uploading) _transfer(true),
          if (downloading) _transfer(false)
        ], eagerError: true)
            .then<void>((_) {
          _stop();
        }, onError: (Object e) {
          if (!_end.isCompleted) {
            _stop(e is HttpException ? e.message : '传输未完成，请检查连接');
          }
        }));
      }
      await _end.future;
      if (!cancelled && failure == null) {
        phase = '正在核对传输路径';
        await Future<void>.delayed(const Duration(milliseconds: 200));
        final sample = await observe().timeout(const Duration(seconds: 5));
        if (sample['session'] != _initial['session']) {
          failure = '完成时原隧道已停止';
          interruptions++;
        } else {
          _latest
            ..clear()
            ..addAll(sample);
        }
      }
    } catch (e) {
      if (!cancelled) {
        failure = e is HttpException ? e.message : '测试未完成，请检查服务与浏览器';
      }
    } finally {
      _poller?.cancel();
      for (final c in _clients.toList()) {
        c.close(force: true);
      }
      clock.stop();
      finished = true;
      phase = cancelled
          ? '已取消'
          : failure ??
              (!complete
                  ? '未完成'
                  : !verified
                      ? '传输完成 · 路径未核实'
                      : clean
                          ? '完成 · 未检测到中断'
                          : '完成 · 存在异常');
      update();
      update = () {}; // Drop the widget closure when only the summary remains.
      await _server?.close(force: true);
    }
  }

  HttpClient _client() {
    if (_end.isCompleted) throw const HttpException('测试已结束');
    final c = HttpClient()
      ..findProxy = ((_) => system ? 'DIRECT' : 'PROXY 127.0.0.1:$port')
      ..connectionTimeout = const Duration(seconds: 10)
      ..autoUncompress = false;
    _clients.add(c);
    return c;
  }

  void _release(HttpClient c) {
    _clients.remove(c);
    c.close(force: true);
  }

  Future<void> _ping() async {
    _pinging = true;
    final c = _client();
    final start = elapsed;
    try {
      await (() async {
        final req =
            await c.getUrl(Uri.parse('$origin/__down?bytes=1&probe=$start'));
        req.followRedirects = false;
        final res = await req.close();
        if (res.statusCode != 200) throw const HttpException('探测失败');
        int n = 0;
        await for (final b in res) {
          n += b.length;
          if (n > 1) throw const HttpException('探测响应过长');
        }
        if (n != 1) throw const HttpException('探测响应不完整');
      })()
          .timeout(const Duration(seconds: 6));
      if (!_end.isCompleted) latency.add(max(1, elapsed - start));
    } catch (_) {
      if (!_end.isCompleted) probeErrors++;
    } finally {
      _release(c);
      _pinging = false;
    }
  }

  Future<void> _transfer(bool sending) async {
    final rng = Random();
    final content = Uint8List(65536);
    if (sending) {
      for (var i = 0; i < content.length; i++) {
        content[i] = rng.nextInt(256);
      }
    }
    int confirmed = 0;
    bool retried = false;
    while (confirmed < bytes && !_end.isCompleted) {
      final size = min(chunkSize, bytes - confirmed);
      final c = _client();
      try {
        final req = await c.openUrl(
            sending ? 'POST' : 'GET',
            Uri.parse(sending
                ? '$origin/__up'
                : '$origin/__down?bytes=$size&part=$confirmed'));
        req.followRedirects = false;
        req.headers.set(HttpHeaders.acceptEncodingHeader, 'identity');
        req.headers.set(HttpHeaders.cacheControlHeader, 'no-store');
        if (sending) {
          req.contentLength = size;
          Stream<List<int>> payload() async* {
            for (var offset = 0; offset < size;) {
              if (_end.isCompleted) throw const HttpException('测试已停止');
              final n = min(content.length, size - offset);
              yield Uint8List.sublistView(content, 0, n);
              offset += n;
              up = confirmed + offset;
              _activity();
            }
          }

          await req.addStream(payload());
        }
        final res = await req.close();
        if (res.statusCode < 200 || res.statusCode >= 300) {
          throw HttpException('HTTP ${res.statusCode}');
        }
        int count = 0;
        await for (final block in res.timeout(const Duration(seconds: 35))) {
          if (_end.isCompleted) return;
          count += block.length;
          if (count > (sending ? 65536 : size)) {
            throw const HttpException('响应超出预期长度');
          }
          if (!sending) down = confirmed + count;
          _activity();
        }
        if (!sending && count != size) throw const HttpException('下载不完整');
        confirmed += size;
        if (sending) {
          confirmedUp = confirmed;
        } else {
          confirmedDown = confirmed;
        }
        _activity();
      } catch (e) {
        if (_end.isCompleted) return;
        errors++;
        if (!retry || retried) rethrow;
        await _inspect();
        if (_end.isCompleted || _failedCheck) rethrow;
        retried = true;
        retries++;
        interruptions++;
        if (sending) {
          up = confirmed;
        } else {
          down = confirmed;
        }
        await Future<void>.delayed(const Duration(milliseconds: 400));
      } finally {
        _release(c);
      }
    }
  }

  Future<void> _serve() async {
    final server =
        _server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
    if (_end.isCompleted) return;
    final rng = Random.secure();
    final path =
        '/${List.generate(24, (_) => rng.nextInt(256).toRadixString(16).padLeft(2, '0')).join()}';
    final local = 'http://127.0.0.1:${server.port}';
    var opened = false, seq = 0;
    server.listen((req) async {
      final res = req.response;
      bool done = false;
      String? fail;
      try {
        res.headers.set('Cache-Control', 'no-store');
        res.headers.set('Referrer-Policy', 'no-referrer');
        res.headers.set('X-Frame-Options', 'DENY');
        res.headers.set('Content-Security-Policy',
            "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self' https://speed.cloudflare.com; frame-ancestors 'none'; base-uri 'none'");
        if (_end.isCompleted ||
            req.headers.value('host') != '127.0.0.1:${server.port}') {
          res.statusCode = 410;
        } else if (req.method == 'GET' && req.uri.path == path && !opened) {
          opened = true;
          _activity();
          phase = '浏览器系统路径测试中';
          res.headers.contentType = ContentType.html;
          res.write(browserDocument);
        } else if (opened &&
            req.method == 'POST' &&
            req.uri.path == '$path/status' &&
            req.headers.value('origin') == local &&
            req.contentLength > 0 &&
            req.contentLength <= 2048) {
          final msg = jsonDecode(await utf8.decoder
              .bind(req)
              .join()
              .timeout(const Duration(seconds: 3))) as Map;
          int bounded(String k, int limit) => (msg[k] as int).clamp(0, limit);
          final n = bounded('seq', 100000);
          if (n > seq) {
            seq = n;
            final u = bounded('up', uploading ? bytes : 0),
                d = bounded('down', downloading ? bytes : 0);
            if (u > up || d > down) _activity();
            up = confirmedUp = u;
            down = confirmedDown = d;
            errors = bounded('errors', 10000);
            retries = bounded('retries', 2);
            interruptions = retries;
            probeErrors = bounded('probeErrors', 10000);
            if (msg['latency'] is int && latency.length < 2000) {
              latency.add(bounded('latency', 60000));
            }
            done = msg['done'] == true;
            if (msg['aborted'] == true) cancelled = true;
            if (done && !complete && !cancelled) fail = '浏览器传输失败或响应不完整';
          }
          res.write('ok');
        } else {
          res.statusCode = 404;
        }
      } catch (_) {
        res.statusCode = 400;
      } finally {
        try {
          await res.close();
        } catch (_) {}
        if (done) _stop(fail);
      }
    }, onError: (_) => _stop('本机测试页已关闭'));
    await openBrowser!('$local$path');
  }

  // Only compile-time code and validated numeric quotas reach the page.
  // There is no bridge to the authenticated control-plane API.
  String get browserDocument =>
      '''<!doctype html><html lang="zh"><meta charset="utf-8">
 <meta name="viewport" content="width=device-width,initial-scale=1"><title>SmartVPN · 系统路径测试</title>
 <style>body{background:#121820;color:#f2f6ff;font:16px/1.7 system-ui;margin:10vw 7vw}small{color:#8adff8}progress,button{width:100%;accent-color:#77ebd8}button{padding:12px;background:#77ebd8;border:none;border-radius:8px;color:#123}#stats{white-space:pre-wrap}</style>
 <small>SmartVPN / 系统 VPN</small><h2 id="phase">正在测试浏览器路径</h2>
 <progress id="bar" value="0" max="$planned"></progress><p id="stats"></p>
 <p>请保持此页在前台。数据由测试页生成，每次请求最多 5 MB。返回 SmartVPN 查看路径核验结果。</p><button id="stop">停止测试</button>
 <script>
 const goal=$bytes,chunk=$chunkSize,allowRetry=$retry,send=$uploading,receive=$downloading;
 '''
      r'''
 const base='https://speed.cloudflare.com/',ctl=new AbortController(),el=id=>document.getElementById(id);
 let up=0,down=0,errors=0,retries=0,probeErrors=0,latency=null,seq=0,aborted=false,ended=false,busy=false;
 const sleep=ms=>new Promise(r=>setTimeout(r,ms));
 const count=n=>(n/1000000).toFixed(1);
 async function tell(done){
   const body=JSON.stringify({up,down,errors,retries,probeErrors,latency,seq:++seq,aborted,done});
   latency=null;
   const ack=new AbortController();
   const deadline=setTimeout(()=>ack.abort(),5000);
   let r;
   try{r=await fetch(location.pathname+'/status',{method:'POST',body,signal:ack.signal});}
   finally{clearTimeout(deadline);}
   if(!r.ok)throw Error('closed');
 }
 function render(){
   el('bar').value=up+down;
   el('stats').textContent='上传 '+count(up)+' MB　下载 '+count(down)+' MB\n传输异常 '+errors+'　重试 '+retries+'　探测失败 '+probeErrors;
 }
 async function finish(label){
   if(ended)return;ended=true;ctl.abort();el('stop').disabled=true;render();
   try{await tell(true);}catch(_){label='本机控制已结束，请返回 SmartVPN 核对';}
   el('phase').textContent=label;
 }
 el('stop').onclick=()=>{aborted=true;finish('已取消');};
 window.addEventListener('pagehide',()=>{aborted=true;finish('页面已关闭');});
 async function transfer(upload){
   let done=0,retried=false;
   while(done<goal&&!ended){
     const size=Math.min(chunk,goal-done);
     try{
       let buf;
       if(upload){
        buf=new Uint8Array(size);
        for(let i=0;i<size;i+=65536)crypto.getRandomValues(buf.subarray(i,i+65536));
       }
       const r=await fetch(base+(upload?'__up':'__down?bytes='+size+'&part='+done),{method:upload?'POST':'GET',body:buf,redirect:'error',credentials:'omit',cache:'no-store',signal:ctl.signal});
       if(!r.ok)throw Error('http');
       const result=await r.arrayBuffer();
       if(!upload&&result.byteLength!==size)throw Error('length');
       done+=size;if(upload)up=done;else down=done;
       render();
     }catch(e){
       if(ended)return;
       errors++;
       if(retried||!allowRetry)throw e;
       retried=true;retries++;await tell(false);await sleep(450);
     }
   }
 }
 async function ping(){
   if(busy||ended)return;
   busy=true;
   const start=performance.now();
   const probe=new AbortController();
   const abort=()=>probe.abort();
   const timeout=setTimeout(abort,6000);
   ctl.signal.addEventListener('abort',abort,{once:true});
   const signal=probe.signal;
   try{
    const r=await fetch(base+'__down?bytes=1&probe='+Date.now(),{signal,credentials:'omit',cache:'no-store'});
    if(!r.ok||(await r.arrayBuffer()).byteLength!==1)throw Error('ping');
    latency=Math.max(1,Math.round(performance.now()-start));
   }catch(_){if(!ended)probeErrors++;}
   finally{clearTimeout(timeout);ctl.signal.removeEventListener("abort",abort);busy=false;}
 }
 async function run(){
   render();
   try{
    await tell(false);
    const beat=setInterval(()=>{if(ended){clearInterval(beat);return;}
      tell(false).catch(()=>finish('已停止'));render();},750);
    const probe=setInterval(()=>{if(ended){clearInterval(probe);return;}ping();},2000);
    await Promise.all([ping(),send?transfer(true):null,receive?transfer(false):null]);
    await finish('传输完成，返回 SmartVPN 核验路径');
   }catch(_){await finish('测试中断，请返回 SmartVPN 查看');}
 }
 run();
 </script></html>''';
}
