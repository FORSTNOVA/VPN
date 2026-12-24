part of '../main.dart';

/// Original two-tone relay mark. The hole in the peak stays transparent.
class _BeaconPainter extends CustomPainter {
  const _BeaconPainter();

  @override
  void paint(Canvas canvas, Size size) {
    final w = size.width, h = size.height;
    final peak = Path()
      ..fillType = PathFillType.evenOdd
      ..moveTo(w * .5, h * .18)
      ..lineTo(w * .98, h * .94)
      ..lineTo(w * .02, h * .94)
      ..close()
      ..moveTo(w * .5, h * .42)
      ..lineTo(w * .61, h * .58)
      ..lineTo(w * .54, h * .68)
      ..lineTo(w * .54, h * .94)
      ..lineTo(w * .46, h * .94)
      ..lineTo(w * .46, h * .68)
      ..lineTo(w * .39, h * .58)
      ..close();
    canvas.drawPath(peak, Paint()..color = Tokens.ink);
    final beacon = Path()
      ..moveTo(w * .5, 0)
      ..lineTo(w * .58, h * .075)
      ..lineTo(w * .5, h * .15)
      ..lineTo(w * .42, h * .075)
      ..close();
    canvas.drawPath(beacon, Paint()..color = Tokens.yellow);
  }

  @override
  bool shouldRepaint(_BeaconPainter oldDelegate) => false;
}

class _TerminalBrand extends StatelessWidget {
  const _TerminalBrand({this.compact = false});
  final bool compact;

  @override
  Widget build(BuildContext context) => Row(
        children: [
          SizedBox.square(
            dimension: compact ? 28 : 36,
            child: const CustomPaint(painter: _BeaconPainter()),
          ),
          const SizedBox(width: 10),
          Flexible(
            child: FittedBox(
              fit: BoxFit.scaleDown,
              alignment: Alignment.centerLeft,
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                mainAxisSize: MainAxisSize.min,
                children: [
                  Text('SmartVPN',
                      style: Tokens.terminal.copyWith(
                          fontSize: compact ? 23 : 28,
                          letterSpacing: 0.3,
                          height: 1,
                          color: Tokens.ink)),
                  if (!compact) ...[
                    const SizedBox(height: 3),
                    const ExcludeSemantics(
                        child:
                            Text('NETWORK TERMINAL', style: Tokens.terminal)),
                  ],
                ],
              ),
            ),
          ),
        ],
      );
}

class _TerminalHeading extends StatelessWidget {
  const _TerminalHeading({
    required this.page,
    required this.mobile,
    required this.trailing,
  });

  final _AppPage page;
  final bool mobile;
  final Widget trailing;

  @override
  Widget build(BuildContext context) {
    final large = MediaQuery.textScalerOf(context).scale(14) > 18;
    final home = page == _AppPage.connect;
    return Row(children: [
      if (mobile && home)
        const Expanded(child: _TerminalBrand(compact: true))
      else ...[
        if (!large) ...[
          ExcludeSemantics(
            child: Text(
              (page.index + 1).toString().padLeft(2, '0'),
              style: Tokens.terminal
                  .copyWith(fontSize: mobile ? 18 : 22, color: Tokens.yellow),
            ),
          ),
          Container(
              width: 2,
              height: 19,
              color: Tokens.yellow,
              transform: Matrix4.skewX(-.24),
              margin: const EdgeInsets.only(left: 12, right: 10)),
        ],
        Expanded(
          child: Wrap(
            spacing: 12,
            crossAxisAlignment: WrapCrossAlignment.center,
            children: [
              Semantics(
                  header: true,
                  child: Text(page.label,
                      style: Tokens.pageTitle
                          .copyWith(fontSize: mobile ? 18 : 22))),
              if (!mobile && !large)
                ExcludeSemantics(
                    child: Text(page.englishCode,
                        style: Tokens.terminal
                            .copyWith(fontSize: 13, letterSpacing: 1.8))),
            ],
          ),
        ),
      ],
      const SizedBox(width: 8),
      ConstrainedBox(
          constraints: BoxConstraints(
              maxWidth: mobile ? MediaQuery.sizeOf(context).width * .49 : 225),
          child: trailing),
    ]);
  }
}

/// The same destinations and focus order are used in both sidebars.
class _TerminalNavItem extends StatelessWidget {
  const _TerminalNavItem({
    required this.page,
    required this.compact,
    required this.selected,
    required this.count,
    required this.onTap,
  });

  final _AppPage page;
  final bool compact;
  final bool selected;
  final String? count;
  final VoidCallback onTap;

  @override
  Widget build(BuildContext context) {
    final large = MediaQuery.textScalerOf(context).scale(14) > 18;
    final fg = selected ? Tokens.background : Tokens.ink;
    final secondary = selected ? const Color(0xFF43505B) : Tokens.inkFaint;
    final label = Text(page.label,
        textAlign: compact ? TextAlign.center : TextAlign.start,
        style: TextStyle(
            color: fg,
            fontSize: compact ? 12 : 15,
            height: 1.25,
            fontWeight: selected ? FontWeight.w800 : FontWeight.w600));
    final icon = Icon(page.icon,
        size: 22, color: selected ? Tokens.background : Tokens.inkMuted);
    return Padding(
      padding: EdgeInsets.symmetric(horizontal: compact ? 7 : 10, vertical: 2),
      child: Semantics(
        selected: selected,
        child: Tooltip(
          message: '${page.label}  Ctrl+${page.index + 1}',
          excludeFromSemantics: true,
          child: TextButton(
            onPressed: onTap,
            style: TextButton.styleFrom(
              backgroundColor: selected ? Tokens.ink : Colors.transparent,
              foregroundColor: fg,
              overlayColor: Tokens.cyan,
              padding: EdgeInsets.zero,
              visualDensity: VisualDensity.standard,
              minimumSize: const Size(48, 52),
              shape: const BeveledRectangleBorder(
                  borderRadius:
                      BorderRadius.only(bottomRight: Radius.circular(8))),
              animationDuration: MediaQuery.disableAnimationsOf(context)
                  ? Duration.zero
                  : const Duration(milliseconds: 140),
            ).copyWith(
              side: WidgetStateProperty.resolveWith((states) =>
                  states.contains(WidgetState.focused)
                      ? BorderSide(
                          color: selected ? Tokens.blue : Tokens.cyan, width: 2)
                      : BorderSide.none),
            ),
            child: Container(
              width: double.infinity,
              decoration: BoxDecoration(
                  border: Border(
                      left: BorderSide(
                          color: selected ? Tokens.yellow : Colors.transparent,
                          width: 4))),
              padding: EdgeInsets.fromLTRB(
                  compact ? 1 : 12, 10, compact ? 5 : 12, 10),
              child: compact
                  ? Column(mainAxisSize: MainAxisSize.min, children: [
                      icon,
                      const SizedBox(height: 5),
                      label,
                    ])
                  : Row(children: [
                      icon,
                      const SizedBox(width: 14),
                      Expanded(
                          child: Column(
                              mainAxisSize: MainAxisSize.min,
                              crossAxisAlignment: CrossAxisAlignment.start,
                              children: [
                            label,
                            if (!large) ...[
                              const SizedBox(height: 3),
                              ExcludeSemantics(
                                  child: Text(page.englishCode,
                                      style: Tokens.terminal
                                          .copyWith(color: secondary))),
                            ],
                          ])),
                      if (count != null && !large)
                        Padding(
                            padding: const EdgeInsets.only(left: 4),
                            child: Text(count!,
                                style: Tokens.terminal
                                    .copyWith(color: secondary, fontSize: 16)))
                      else if (selected && !large)
                        const SizedBox(
                            width: 24,
                            child: _AkStripes(
                                height: 12, color: Color(0x40252D34))),
                    ]),
            ),
          ),
        ),
      ),
    );
  }
}
