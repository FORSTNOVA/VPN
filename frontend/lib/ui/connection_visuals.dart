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
          constraints: const BoxConstraints(minHeight: 48),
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

/// Active settings are legible readouts. A disabled FilterChip fades its text
/// and makes the current protection settings hard to check.
class _RoutingSetting extends StatelessWidget {
  const _RoutingSetting({
    required this.label,
    required this.tooltip,
    required this.selected,
    required this.connected,
    required this.onChanged,
  });

  final String label, tooltip;
  final bool selected, connected;
  final ValueChanged<bool>? onChanged;

  @override
  Widget build(BuildContext context) {
    if (!connected) {
      return FilterChip(
        label: Center(heightFactor: 1, child: Text(label)),
        tooltip: tooltip,
        selected: selected,
        onSelected: onChanged,
      );
    }
    final color = selected ? Tokens.ok : Tokens.inkFaint;
    return Semantics(
      label: label,
      value: selected ? '已开启' : '已关闭',
      readOnly: true,
      excludeSemantics: true,
      child: Tooltip(
        message: tooltip,
        child: Container(
          constraints: const BoxConstraints(minHeight: 36),
          padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 6),
          color: Tokens.surfaceElevated,
          child: Row(spacing: 6, children: [
            Expanded(
                child: Text(label,
                    style: Tokens.small.copyWith(color: Tokens.ink))),
            Icon(
                selected
                    ? Icons.check_circle_outline
                    : Icons.remove_circle_outline,
                color: color,
                size: 15),
            Text(selected ? '开' : '关',
                style: Tokens.hint.copyWith(color: color)),
          ]),
        ),
      ),
    );
  }
}

/// The whole summary opens the detailed view, including its numeric values.
class _SessionTraffic extends StatelessWidget {
  const _SessionTraffic({required this.snapshot, required this.onOpen});
  final TrafficSnapshot snapshot;
  final VoidCallback onOpen;

  @override
  Widget build(BuildContext context) {
    final scale = MediaQuery.textScalerOf(context).scale(15) / 15;
    return _Panel(
      padding: EdgeInsets.zero,
      child: Tooltip(
        message: '查看连接明细',
        child: InkWell(
          onTap: onOpen,
          child: Padding(
            padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 14),
            child: LayoutBuilder(builder: (context, space) {
              final wide = space.maxWidth >= 680 * scale;
              const title =
                  Row(mainAxisSize: MainAxisSize.min, spacing: 8, children: [
                Icon(TerminalIcons.traffic, size: 18, color: Tokens.cyan),
                Flexible(child: Text('实时流量', style: Tokens.section)),
              ]);
              const arrow = Icon(Icons.arrow_forward_rounded,
                  size: 18, color: Tokens.inkMuted);
              final summary = LayoutBuilder(builder: (context, area) {
                final columns =
                    wide ? 5 : (area.maxWidth >= 202 * scale ? 2 : 1);
                return _Stats(
                  columnWidth: (area.maxWidth - 12 * (columns - 1)) / columns,
                  spacing: 12,
                  items: [
                    ('上行速率', rateLabel(snapshot.uploadRate)),
                    ('下行速率', rateLabel(snapshot.downloadRate)),
                    ('本次上行', byteLabel(snapshot.uploadTotal)),
                    ('本次下行', byteLabel(snapshot.downloadTotal)),
                    if (wide) ('当前连接', '${snapshot.connectionCount}'),
                  ],
                );
              });
              if (wide) {
                return Row(spacing: 20, children: [
                  title,
                  Expanded(child: summary),
                  arrow,
                ]);
              }
              return Column(spacing: 12, children: [
                Row(spacing: 8, children: [
                  const Expanded(child: title),
                  Expanded(
                      child: Text('${snapshot.connectionCount} 个连接',
                          textAlign: TextAlign.right, style: Tokens.hint)),
                  arrow,
                ]),
                summary,
              ]);
            }),
          ),
        ),
      ),
    );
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
            alignment: const Alignment(0.31, -0.89),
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
              const Color(0xFA0C131D),
              const Color(0xDA111B28),
              dense ? const Color(0xBC0C1219) : const Color(0x060D151E),
            ],
            stops: [0, compact ? .55 : .40, compact ? .86 : .66],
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
    required this.setup,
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
  final ({VoidCallback importLink, VoidCallback add})? setup;
  final Widget probe;
  final VoidCallback onToggle;
  final String statusDetail, stateLabel;
  final Color stateColor;

  @override
  Widget build(BuildContext context) {
    final progress = changing ? .5 : (effective ? 1.0 : 0.0);
    final color = changing || setup != null ? Tokens.yellow : stateColor;
    final reduced = MediaQuery.disableAnimationsOf(context);
    final scale = MediaQuery.textScalerOf(context).scale(16) / 16;
    final setupActions = setup;
    final action = FilledButton.icon(
      style: FilledButton.styleFrom(
        backgroundColor: connected ? Tokens.ink : Tokens.yellow,
        foregroundColor: Tokens.background,
        disabledBackgroundColor: Tokens.surfaceElevated,
        disabledForegroundColor: changing ? Tokens.yellow : Tokens.inkMuted,
        visualDensity: VisualDensity.standard,
        minimumSize: const Size(192, 50),
        padding: const EdgeInsets.symmetric(horizontal: 18, vertical: 12),
        textStyle:
            Tokens.body.copyWith(fontSize: 15, fontWeight: FontWeight.w800),
        shape: const BeveledRectangleBorder(
          borderRadius: BorderRadius.only(bottomRight: Radius.circular(13)),
        ),
      ).copyWith(
        side: WidgetStateProperty.resolveWith((s) =>
            s.contains(WidgetState.focused)
                ? const BorderSide(color: Tokens.blue, width: 3)
                : BorderSide.none),
      ),
      onPressed: setupActions != null
          ? setupActions.importLink
          : busy || changing || !serviceReady
              ? null
              : onToggle,
      icon: Icon(
          setupActions != null
              ? TerminalIcons.subscriptions
              : changing
                  ? Icons.sync_rounded
                  : connected
                      ? Icons.stop_rounded
                      : Icons.power_settings_new,
          size: 21),
      label: Text(setupActions != null
          ? '导入订阅链接'
          : changing
              ? stateLabel
              : connected
                  ? '断开代理连接'
                  : '启动代理连接'),
    );
    return ColoredBox(
      color: Tokens.rail,
      child: Column(crossAxisAlignment: CrossAxisAlignment.stretch, children: [
        LayoutBuilder(builder: (context, space) {
          final compact = space.maxWidth < 620;
          final large = scale > 1.18;
          final padding = compact ? 18.0 : 32.0;
          final insets = EdgeInsets.symmetric(
              horizontal: padding, vertical: compact ? 20 : 28);
          final available = space.deflate(insets).maxWidth;
          final textWidth = compact
              ? large
                  ? available
                  : math.max(available * .74, math.min(available, 216.0))
              : math.min(available * .55, 510.0);
          final state = Semantics(
            header: true,
            liveRegion: true,
            child: Text(stateLabel,
                style: Tokens.pageTitle.copyWith(
                  fontSize: compact ? (effective ? 18 : 22) : 30,
                  height: 1.2,
                  letterSpacing: .1,
                )),
          );
          return Stack(children: [
            Positioned.fill(
                child: _RelayBackdrop(compact: compact, largeText: large)),
            Positioned(
                left: 0,
                top: 0,
                bottom: 0,
                child:
                    ColoredBox(color: color, child: const SizedBox(width: 4))),
            Positioned(
                right: 0,
                bottom: 0,
                child: ExcludeSemantics(
                    child: SizedBox(
                        width: compact ? 48 : 82,
                        child: const _AkStripes(
                            height: 7, color: Tokens.yellow)))),
            Padding(
              padding: insets,
              child: SizedBox(
                width: textWidth,
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Row(children: [
                      ExcludeSemantics(
                          child: RepaintBoundary(
                        child: TweenAnimationBuilder<double>(
                          tween: Tween(begin: progress, end: progress),
                          duration: reduced
                              ? Duration.zero
                              : const Duration(milliseconds: 320),
                          curve: Curves.easeOutCubic,
                          builder: (_, value, child) => CustomPaint(
                            painter: _ConnectionRingPainter(
                              progress: value,
                              ringColor: color,
                              connected: effective,
                            ),
                            child: child,
                          ),
                          child: SizedBox.square(
                            dimension: compact ? 40 : 54,
                            child: Icon(statusIcon,
                                size: compact ? 19 : 26, color: color),
                          ),
                        ),
                      )),
                      SizedBox(width: compact ? 8 : 14),
                      Expanded(
                          child: Column(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: [
                          if (!large) ...[
                            ExcludeSemantics(
                                child: Text(
                                    setupActions == null
                                        ? 'CONNECTION'
                                        : 'QUICK START',
                                    style: Tokens.terminal.copyWith(
                                        color: color,
                                        letterSpacing: 2.1,
                                        fontSize: compact ? 11 : 13))),
                            const SizedBox(height: 4),
                          ],
                          state,
                        ],
                      )),
                    ]),
                    SizedBox(height: compact ? 10 : 14),
                    Text(statusDetail,
                        style: Tokens.body.copyWith(
                            fontSize: compact ? 13 : 14,
                            color: const Color(0xFFDEE7EE))),
                    SizedBox(height: compact ? 18 : 24),
                    if (setupActions != null)
                      Wrap(
                          spacing: 8,
                          runSpacing: 4,
                          crossAxisAlignment: WrapCrossAlignment.center,
                          children: [
                            action,
                            TextButton.icon(
                              icon: const Icon(Icons.add, size: 18),
                              onPressed: setupActions.add,
                              label: const Text('添加自定义节点'),
                            ),
                          ])
                    else if (compact)
                      SizedBox(width: double.infinity, child: action)
                    else
                      action,
                  ],
                ),
              ),
            ),
          ]);
        }),
        if (setupActions == null) ...[const Divider(), probe],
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
