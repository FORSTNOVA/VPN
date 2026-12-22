part of '../main.dart';

enum _ConnectionChange { start, stop }

/// Animate only the incoming page. Old forms, focus nodes and listeners
/// leave the tree as soon as navigation changes.
class _PageEntrance extends StatelessWidget {
  const _PageEntrance({super.key, required this.child});
  final Widget child;

  @override
  Widget build(BuildContext context) {
    if (MediaQuery.disableAnimationsOf(context)) return child;
    return TweenAnimationBuilder<double>(
      tween: Tween(begin: 0.0, end: 1.0),
      curve: Curves.easeOutCubic,
      duration: const Duration(milliseconds: 180),
      child: child,
      builder: (_, value, content) => Transform.translate(
        offset: Offset(0, (1 - value) * 6),
        child: Opacity(opacity: value, child: content),
      ),
    );
  }
}

/// Show the active chain in transport order, using the available panel width.
class _PathSurface extends StatelessWidget {
  const _PathSurface({
    required this.stateLabel,
    required this.stateColor,
    required this.hops,
    required this.regionLabel,
    required this.connected,
    required this.stats,
    this.onTapNode,
    this.onTapRegion,
  });

  final String stateLabel, regionLabel;
  final List<String> hops;
  final Color stateColor;
  final bool connected;
  final List<(String, String)> stats;
  final VoidCallback? onTapNode, onTapRegion;

  @override
  Widget build(BuildContext context) {
    final textScale = MediaQuery.textScalerOf(context).scale(13) / 13;
    final active = connected;

    return _Panel(
      highlighted: active,
      accentColor: stateColor,
      padding: const EdgeInsets.fromLTRB(18, 18, 18, 18),
      child: Column(crossAxisAlignment: CrossAxisAlignment.stretch, children: [
        Row(children: [
          Expanded(
              child: _SectionHeader(
            title: stateLabel,
            subtitle: 'ROUTE',
            icon: TerminalIcons.route,
          )),
          if (hops.length > 1) ...[
            const SizedBox(width: 8),
            Padding(
                padding: const EdgeInsets.only(bottom: 12),
                child: _Badge(
                  label: '${hops.length} 跳',
                  color: active ? Tokens.cyan : Tokens.inkMuted,
                  tint: active ? Tokens.cyanTint : Tokens.idleTint,
                )),
          ],
        ]),
        LayoutBuilder(builder: (_, c) {
          final horizontal =
              c.maxWidth >= 424 && textScale < 1.25 && hops.length <= 2;
          Widget segment(int index) => _Connector(
              key: ValueKey((index, Object.hashAll(hops))),
              active: active,
              vertical: !horizontal,
              second: index == 1);
          if (horizontal) {
            return Row(children: [
              _originTag(),
              segment(0),
              Expanded(flex: 3, child: _nodeTile(hops, active)),
              segment(1),
              Expanded(flex: 2, child: _regionTile(active)),
            ]);
          }
          return Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                Align(alignment: Alignment.centerLeft, child: _originTag()),
                segment(0),
                _nodeTile(hops, active),
                segment(1),
                _regionTile(active),
              ]);
        }),
        const SizedBox(height: 18),
        const Divider(),
        const SizedBox(height: 16),
        LayoutBuilder(builder: (_, constraints) {
          final width = constraints.maxWidth;
          final columns =
              width >= 300 * textScale ? 3 : (width >= 192 * textScale ? 2 : 1);
          return _Stats(
            items: stats,
            actions: {'锁定地区': onTapRegion},
            columnWidth: (width - (columns - 1) * 16) / columns,
            spacing: 16,
          );
        }),
      ]),
    );
  }

  Widget _originTag() => const Row(mainAxisSize: MainAxisSize.min, children: [
        Icon(TerminalIcons.origin, size: 19, color: Tokens.inkMuted),
        SizedBox(width: 6),
        Text('本机', style: Tokens.section),
      ]);

  Widget _nodeTile(List<String> hops, bool active) => _RouteTile(
        caption: hops.length > 1 ? '多跳路径' : '代理节点',
        active: active,
        onTap: onTapNode,
        trailingIcon: TerminalIcons.transfer,
        child: hops.length == 1
            ? Text(hops.first, softWrap: true, style: _valueStyle(active))
            : Wrap(
                spacing: 4,
                runSpacing: 4,
                crossAxisAlignment: WrapCrossAlignment.center,
                children: [
                  for (var i = 0; i < hops.length; i++) ...[
                    if (i > 0)
                      Icon(Icons.chevron_right_rounded,
                          size: 14,
                          color: active
                              ? Tokens.cyan.withValues(alpha: 0.8)
                              : Tokens.inkFaint),
                    Text(hops[i], softWrap: true, style: _valueStyle(active)),
                  ],
                ],
              ),
      );

  Widget _regionTile(bool active) => _RouteTile(
        caption: '出口地区',
        active: active,
        onTap: onTapRegion,
        trailingIcon: TerminalIcons.region,
        child: Text(regionLabel, softWrap: true, style: _valueStyle(active)),
      );

  TextStyle _valueStyle(bool active) => TextStyle(
        fontFamily: Tokens.fontFamily,
        fontFamilyFallback: Tokens.fontFamilyFallback,
        fontSize: 12.5,
        fontWeight: FontWeight.w700,
        height: 1.35,
        color: active ? Tokens.cyan : Tokens.ink,
      );
}

class _RouteTile extends StatelessWidget {
  const _RouteTile({
    required this.caption,
    required this.active,
    required this.child,
    this.onTap,
    this.trailingIcon,
  });

  final String caption;
  final bool active;
  final Widget child;
  final VoidCallback? onTap;
  final IconData? trailingIcon;

  @override
  Widget build(BuildContext context) {
    return Material(
      color: active ? Tokens.cyanTint : Tokens.surfaceElevated,
      child: InkWell(
        onTap: onTap,
        child: ConstrainedBox(
          constraints: const BoxConstraints(minHeight: 44),
          child: Padding(
            padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 7),
            child: Row(children: [
              Expanded(
                child: Column(
                  mainAxisSize: MainAxisSize.min,
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Text(caption,
                        style: const TextStyle(
                            fontSize: 10.5,
                            color: Tokens.inkMuted,
                            height: 1.2)),
                    const SizedBox(height: 2),
                    child,
                  ],
                ),
              ),
              if (onTap != null && trailingIcon != null) ...[
                const SizedBox(width: 6),
                Icon(trailingIcon,
                    size: 15, color: active ? Tokens.cyan : Tokens.inkMuted),
              ],
            ]),
          ),
        ),
      ),
    );
  }
}

/// Custom-painted route connector with one-shot light-up progress.
class _Connector extends StatelessWidget {
  const _Connector({
    super.key,
    required this.active,
    required this.vertical,
    required this.second,
  });

  final bool active, vertical, second;

  @override
  Widget build(BuildContext context) {
    final target = active ? 1.0 : 0.0;
    final reduced = MediaQuery.disableAnimationsOf(context);
    final delay = second == active;
    return Align(
      alignment: vertical ? Alignment.centerLeft : Alignment.center,
      child: Padding(
        padding: vertical
            ? const EdgeInsets.only(left: 17)
            : const EdgeInsets.symmetric(horizontal: 5),
        child: RepaintBoundary(
          child: TweenAnimationBuilder<double>(
            tween: Tween(begin: reduced ? target : 0.0, end: target),
            curve: Interval(delay ? 0.38 : 0, delay ? 1 : 0.62,
                curve: Curves.easeOutCubic),
            duration:
                reduced ? Duration.zero : const Duration(milliseconds: 420),
            builder: (_, progress, __) => CustomPaint(
              size: vertical ? const Size(12, 15) : const Size(26, 12),
              painter: _ConnectorPainter(
                  color: Tokens.cyan, progress: progress, vertical: vertical),
            ),
          ),
        ),
      ),
    );
  }
}

class _ConnectorPainter extends CustomPainter {
  const _ConnectorPainter({
    required this.color,
    required this.progress,
    required this.vertical,
  });

  final Color color;
  final double progress;
  final bool vertical;

  @override
  void paint(Canvas canvas, Size size) {
    final mx = size.width / 2, my = size.height / 2;
    final start = vertical ? Offset(mx, 0) : Offset(0, my);
    final end = vertical ? Offset(mx, size.height) : Offset(size.width, my);
    canvas.drawLine(
        start,
        end,
        Paint()
          ..color = Tokens.hairline
          ..strokeWidth = 1.5);
    if (progress > 0.0) {
      canvas.drawLine(
        start,
        Offset.lerp(start, end, progress)!,
        Paint()
          ..color = color.withValues(alpha: 0.85)
          ..strokeWidth = 1.8
          ..strokeCap = StrokeCap.round,
      );
    }
    final lit = progress >= 0.5;
    final r = lit ? 3.4 : 2.8;
    final diamond = Path()
      ..moveTo(mx, my - r)
      ..lineTo(mx + r, my)
      ..lineTo(mx, my + r)
      ..lineTo(mx - r, my)
      ..close();
    canvas.drawPath(diamond, Paint()..color = lit ? color : Tokens.inkFaint);
  }

  @override
  bool shouldRepaint(covariant _ConnectorPainter old) =>
      old.color != color ||
      old.progress != progress ||
      old.vertical != vertical;
}

/// Keep related controls on one row when possible. Widths respond to the
/// available panel space and the platform text scale, including on desktop.
class _ControlGrid extends StatelessWidget {
  const _ControlGrid.actions({required this.children}) : toolbar = true;
  const _ControlGrid.routing({required this.children}) : toolbar = false;

  final bool toolbar;
  final List<Widget> children;

  @override
  Widget build(BuildContext context) {
    final scale = MediaQuery.textScalerOf(context).scale(13) / 13;
    return LayoutBuilder(builder: (_, constraints) {
      final width = constraints.maxWidth;
      final columns = switch ((toolbar, width / scale)) {
        (true, >= 620) => 4,
        (false, >= 540) => 3,
        (true, >= 264) || (false, >= 295) => 2,
        _ => 1,
      };
      final gap = toolbar ? 1.0 : 8.0;
      final itemWidth = (width - (columns - 1) * gap) / columns;
      final grid = Wrap(
        spacing: gap,
        runSpacing: toolbar ? 1 : 4,
        children: [
          for (final child in children)
            SizedBox(width: itemWidth, child: child),
        ],
      );
      if (!toolbar) return grid;

      final style = TextButton.styleFrom(
        padding: const EdgeInsets.symmetric(horizontal: 5, vertical: 9),
        minimumSize: const Size(48, 48),
        foregroundColor: Tokens.ink,
        backgroundColor: Tokens.surface,
        iconColor: Tokens.cyan,
        disabledIconColor: Tokens.inkFaint,
        disabledForegroundColor: Tokens.inkFaint,
        shape: const RoundedRectangleBorder(),
        textStyle: Tokens.body.copyWith(
            fontSize: 12.5, height: 1.25, fontWeight: FontWeight.w700),
      );
      return TextButtonTheme(
        data: TextButtonThemeData(style: style),
        child: OutlinedButtonTheme(
          data: OutlinedButtonThemeData(
              style: style.copyWith(
                  side: const WidgetStatePropertyAll(BorderSide.none))),
          child: ColoredBox(color: Tokens.hairline, child: grid),
        ),
      );
    });
  }
}

/// Station artwork stays static when measurements or connection state change.
class _RelayBackdrop extends StatelessWidget {
  const _RelayBackdrop({required this.compact, required this.largeText});
  final bool compact, largeText;

  @override
  Widget build(BuildContext context) {
    final dense = compact && largeText;
    return RepaintBoundary(
      child: Stack(fit: StackFit.expand, children: [
        LayoutBuilder(builder: (context, size) {
          // BoxFit.cover must fill both axes. Keep a small set of cache keys
          // instead of decoding a new image at every step of a window resize.
          final pixels = math.max(size.maxWidth, size.maxHeight * 2021 / 778) *
              MediaQuery.devicePixelRatioOf(context);
          return Image.asset(
            'assets/relay_station.jpg',
            fit: BoxFit.cover,
            alignment: const Alignment(0.2, -0.90),
            excludeFromSemantics: true,
            cacheWidth: switch (pixels) {
              <= 1024 => 1024,
              <= 1536 => 1536,
              _ => null,
            },
          );
        }),
        DecoratedBox(
            decoration: BoxDecoration(
          gradient: LinearGradient(
            colors: [
              const Color(0xFA0E131A),
              const Color(0xD61A212B),
              dense ? const Color(0xAD0C1219) : const Color(0x000D151E),
            ],
            stops: [0, compact ? .53 : .34, compact ? .82 : .66],
          ),
        )),
      ]),
    );
  }
}

/// Primary connection control card with custom-painted state ring.
class _PowerSwitchHero extends StatelessWidget {
  const _PowerSwitchHero({
    required this.connected,
    required this.busy,
    required this.serviceReady,
    required this.probe,
    required this.onToggle,
    required this.statusDetail,
    required this.stateLabel,
    required this.stateColor,
    required this.changing,
    required this.effective,
    required this.statusIcon,
  });

  final bool connected, busy, changing, effective;
  final IconData statusIcon;
  final bool serviceReady;
  final Widget probe;
  final VoidCallback onToggle;
  final String statusDetail, stateLabel;
  final Color stateColor;

  @override
  Widget build(BuildContext context) {
    final disabled = busy || changing || !serviceReady;
    final ringColor = changing ? Tokens.yellow : stateColor;
    final reduced = MediaQuery.disableAnimationsOf(context);
    final target = changing ? 0.5 : (effective ? 1.0 : 0.0);
    return ColoredBox(
      color: Tokens.rail,
      child: Column(crossAxisAlignment: CrossAxisAlignment.stretch, children: [
        LayoutBuilder(builder: (context, constraints) {
          final compact = constraints.maxWidth < 560;
          final large = MediaQuery.textScalerOf(context).scale(16) > 18;
          final padding = compact ? 16.0 : 28.0;
          final width = constraints.maxWidth;
          final contentWidth = compact
              ? (large ? width - 2 * padding : width * .67 - padding)
              : math.min(440.0, width * .54 - padding);
          return Stack(children: [
            Positioned.fill(
                child: _RelayBackdrop(compact: compact, largeText: large)),
            Positioned(
                left: 0,
                top: 0,
                bottom: 0,
                child: ColoredBox(
                    color: ringColor, child: const SizedBox(width: 3))),
            Padding(
              padding: EdgeInsets.symmetric(
                  horizontal: padding, vertical: compact ? 17 : 24),
              child: SizedBox(
                width: contentWidth,
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Row(children: [
                      ExcludeSemantics(
                        child: RepaintBoundary(
                          child: TweenAnimationBuilder<double>(
                            tween: Tween(begin: target, end: target),
                            duration: reduced
                                ? Duration.zero
                                : const Duration(milliseconds: 360),
                            curve: Curves.easeOutCubic,
                            builder: (_, progress, child) => CustomPaint(
                              painter: _ConnectionRingPainter(
                                progress: progress,
                                ringColor: ringColor,
                                connected: effective,
                              ),
                              child: child,
                            ),
                            child: SizedBox.square(
                              dimension: compact ? 40 : 55,
                              child: Icon(statusIcon,
                                  size: compact ? 18 : 25, color: ringColor),
                            ),
                          ),
                        ),
                      ),
                      SizedBox(width: compact ? 7 : 12),
                      Expanded(
                          child: Column(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: [
                          ExcludeSemantics(
                              child: Text('CONNECTION',
                                  style: Tokens.terminal.copyWith(
                                      color: ringColor,
                                      letterSpacing: 1.8,
                                      fontSize: compact ? 10 : 12))),
                          const SizedBox(height: 3),
                          Semantics(
                            liveRegion: true,
                            child: Text(stateLabel,
                                softWrap: true,
                                style: TextStyle(
                                  fontSize:
                                      compact ? (width < 320 ? 16 : 17) : 25,
                                  fontWeight: FontWeight.w800,
                                  color: Tokens.ink,
                                  height: 1.24,
                                )),
                          ),
                        ],
                      )),
                    ]),
                    SizedBox(height: compact ? 9 : 12),
                    ConstrainedBox(
                      constraints: BoxConstraints(
                        minHeight: MediaQuery.textScalerOf(context)
                                .scale(compact ? 12 : 13) *
                            3,
                      ),
                      child: Text(statusDetail,
                          style: Tokens.small.copyWith(
                              color: const Color(0xFFDFE7EE),
                              fontSize: compact ? 12 : 13)),
                    ),
                    SizedBox(height: compact ? 13 : 18),
                    SizedBox(
                      width: compact ? 178 : 208,
                      child: FilledButton.icon(
                        style: FilledButton.styleFrom(
                          backgroundColor:
                              connected ? Tokens.ink : Tokens.yellow,
                          foregroundColor: Tokens.background,
                          disabledBackgroundColor: Tokens.surfaceElevated,
                          disabledForegroundColor:
                              changing ? Tokens.yellow : Tokens.inkMuted,
                          padding: const EdgeInsets.symmetric(
                              horizontal: 12, vertical: 11),
                          shape: const BeveledRectangleBorder(
                              borderRadius: BorderRadius.only(
                                  bottomRight: Radius.circular(10))),
                          side: BorderSide.none,
                        ),
                        onPressed: disabled ? null : onToggle,
                        icon: Icon(
                            changing
                                ? Icons.sync_rounded
                                : (connected
                                    ? Icons.stop_rounded
                                    : Icons.power_settings_new),
                            size: 20),
                        label: Text(changing
                            ? stateLabel
                            : (connected ? '断开代理连接' : '启动代理连接')),
                      ),
                    ),
                  ],
                ),
              ),
            ),
          ]);
        }),
        const Divider(),
        probe,
      ]),
    );
  }
}

class _ConnectionRingPainter extends CustomPainter {
  const _ConnectionRingPainter({
    required this.progress,
    required this.ringColor,
    required this.connected,
  });

  final double progress;
  final Color ringColor;
  final bool connected;

  @override
  void paint(Canvas canvas, Size size) {
    final c = Offset(size.width / 2, size.height / 2);
    final r = math.min(size.width, size.height) / 2 - 6;
    canvas.drawCircle(
        c, r + 3, Paint()..color = Tokens.background.withValues(alpha: 0.60));
    canvas.drawCircle(
        c,
        r,
        Paint()
          ..color = ringColor.withValues(alpha: 0.32)
          ..style = PaintingStyle.stroke
          ..strokeWidth = 1.5);
    final tick = Paint()
      ..color = connected ? ringColor : Tokens.inkMuted
      ..strokeWidth = 1.2;
    for (var i = 0; i < 4; i++) {
      final a = i * math.pi / 2;
      canvas.drawLine(
        Offset(c.dx + (r - 3.5) * math.cos(a), c.dy + (r - 3.5) * math.sin(a)),
        Offset(c.dx + (r + 3.5) * math.cos(a), c.dy + (r + 3.5) * math.sin(a)),
        tick,
      );
    }
    if (progress > 0.005) {
      canvas.drawArc(
        Rect.fromCircle(center: c, radius: r),
        -math.pi / 2,
        2 * math.pi * progress.clamp(0.0, 1.0),
        false,
        Paint()
          ..color = ringColor
          ..style = PaintingStyle.stroke
          ..strokeWidth = 2.8
          ..strokeCap = StrokeCap.butt,
      );
    }
  }

  @override
  bool shouldRepaint(covariant _ConnectionRingPainter old) =>
      old.progress != progress ||
      old.ringColor != ringColor ||
      old.connected != connected;
}
