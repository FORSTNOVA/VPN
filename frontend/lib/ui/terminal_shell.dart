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
  const _TerminalHeading(
      {required this.page, required this.compact, this.trailing});
  final _AppPage page;
  final bool compact;
  final Widget? trailing;

  @override
  Widget build(BuildContext context) {
    final large = MediaQuery.textScalerOf(context).scale(14) > 18;
    return Row(
      children: [
        ExcludeSemantics(
          child: ColoredBox(
            color: Tokens.yellow,
            child: Padding(
              padding: const EdgeInsets.symmetric(horizontal: 7, vertical: 2),
              child: Text((page.index + 1).toString().padLeft(2, '0'),
                  style: Tokens.terminal.copyWith(
                      fontSize: compact ? 15 : 18,
                      color: Tokens.background,
                      letterSpacing: 0.5)),
            ),
          ),
        ),
        const SizedBox(width: 10),
        Expanded(
            child: Wrap(
          spacing: 10,
          crossAxisAlignment: WrapCrossAlignment.center,
          children: [
            Semantics(
                header: true,
                child: Text(page.label,
                    style: Tokens.pageTitle
                        .copyWith(fontSize: compact ? 18 : 22))),
            if (!large)
              ExcludeSemantics(
                  child: Text(page.englishCode,
                      style: Tokens.terminal
                          .copyWith(fontSize: compact ? 12 : 14))),
          ],
        )),
        if (trailing case final status?) ...[
          const SizedBox(width: 16),
          status,
        ] else if (!large)
          const SizedBox(
              width: 32,
              child: _AkStripes(height: 8, color: Tokens.hairlineBright)),
      ],
    );
  }
}

/// Side navigation shares the same destinations and glyphs as the bottom bar.
class _TerminalNavItem extends StatelessWidget {
  const _TerminalNavItem(
      {required this.page,
      required this.selected,
      required this.count,
      required this.onTap});
  final _AppPage page;
  final bool selected;
  final String? count;
  final VoidCallback onTap;

  @override
  Widget build(BuildContext context) {
    final fg = selected ? Tokens.background : Tokens.ink;
    final secondary = selected ? const Color(0xFF4A535C) : Tokens.inkMuted;
    return Padding(
      padding: const EdgeInsets.fromLTRB(10, 2, 10, 2),
      child: Semantics(
        selected: selected,
        button: true,
        child: Material(
          color: selected ? Tokens.ink : Colors.transparent,
          animationDuration: MediaQuery.disableAnimationsOf(context)
              ? Duration.zero
              : const Duration(milliseconds: 120),
          child: InkWell(
            onTap: onTap,
            hoverColor: selected ? Tokens.yellowTint : Tokens.surfaceElevated,
            focusColor: Tokens.cyanTint,
            child: Container(
              padding: const EdgeInsets.fromLTRB(13, 11, 10, 11),
              decoration: BoxDecoration(
                  border: Border(
                      left: BorderSide(
                          color: selected ? Tokens.yellow : Colors.transparent,
                          width: 4))),
              child: Row(children: [
                Icon(page.icon, color: fg, size: 22),
                const SizedBox(width: 12),
                Expanded(
                    child: Column(
                  mainAxisSize: MainAxisSize.min,
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Text(page.label,
                        style: TextStyle(
                            color: fg,
                            fontSize: 14,
                            height: 1.25,
                            fontWeight:
                                selected ? FontWeight.w800 : FontWeight.w600)),
                    const SizedBox(height: 3),
                    ExcludeSemantics(
                        child: Text(page.englishCode,
                            maxLines: 1,
                            overflow: TextOverflow.ellipsis,
                            style: Tokens.terminal.copyWith(color: secondary))),
                  ],
                )),
                if (count case final value?)
                  Container(
                    constraints: const BoxConstraints(maxWidth: 49),
                    color:
                        selected ? Tokens.background : Tokens.surfaceElevated,
                    padding:
                        const EdgeInsets.symmetric(horizontal: 6, vertical: 1),
                    child: Text(value,
                        maxLines: 1,
                        overflow: TextOverflow.ellipsis,
                        style: Tokens.terminal.copyWith(
                            color: selected ? Tokens.yellow : Tokens.cyan,
                            fontSize: 14)),
                  )
                else if (selected)
                  const SizedBox(
                      width: 20,
                      child: _AkStripes(height: 12, color: Color(0x38252D34))),
              ]),
            ),
          ),
        ),
      ),
    );
  }
}
