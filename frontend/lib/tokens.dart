import 'package:flutter/material.dart';

/// Shared shell, panel and control styles for both platforms.
abstract final class Tokens {
  // Neutral scale
  static const akGray0 = Color(0xFFFFFFFF);
  static const akGray50 = Color(0xFFF5F5F5);
  static const akGray800 = Color(0xFF313131);
  static const akGray850 = Color(0xFF272727);
  static const akGray900 = Color(0xFF1D1F20);
  static const akGray950 = Color(0xFF14161A);
  static const akGray1000 = Color(0xFF000000);

  // Command accents
  static const yellow = Color(0xFFFFD338);
  static const yellowHover = Color(0xFFFFE26B);
  static const yellowDark = Color(0xFFDCAA23);
  static const yellowTint = Color(0x24FFD338);
  static const yellowGlow = Color(0x38FFD338);
  static const akYellow500 = yellow;

  // Links, routes and telemetry
  static const cyan = Color(0xFF66D3F5);
  static const cyanNeon = Color(0xFF8CDEFA);
  static const cyanGlow = Color(0x3866D3F5);
  static const cyanTint = Color(0x1F66D3F5);
  static const akCyan500 = cyan;
  static const akCyan400 = Color(0xFF22BBFF);
  static const akCyan200 = Color(0xFF7EE5FF);

  static const blue = Color(0xFF0098DC);
  static const blueBright = Color(0xFF00AAFC);
  static const blueGlow = Color(0x380098DC);
  static const akBlue500 = blue;
  static const akBlue400 = Color(0xFF00B0FF);

  // Backward-compatible aliases for existing references
  static const jade = cyan;
  static const jadeDeep = blueBright;
  static const jadeTint = cyanTint;

  // Signal & Status Colours
  static const ok = Color(0xFF63E6B4);
  static const okTint = Color(0x2263E6B4);
  static const warn = yellow;
  static const warnTint = yellowTint;
  static const bad = Color(0xFFC82A36);
  static const badTint = Color(0x28C82A36);
  static const errorInk = Color(0xFFFF8991);
  static const idle = Color(0xFF6E8094);
  static const idleTint = Color(0x206E8094);
  static const recovery = akBlue400;

  // Neutral surfaces keep the status and route colours distinct.
  static const background = Color(0xFF0F1318);
  static const rail = Color(0xFF161B21);
  static const surface = Color(0xFF1D242C);
  static const surfaceElevated = Color(0xFF28323D);
  static const hairline = Color(0xFF34404B);
  static const hairlineBright = Color(0xFF515B65);
  static const ink = Color(0xFFF4F6F7);
  static const inkMuted = Color(0xFFB6C3CE);
  static const inkFaint = Color(0xFF98A7B5);

  static const radiusPanel = 3.0;
  static const mobileBreakpoint = 600.0;
  static const expandedBreakpoint = 840.0;
  static const compactRailWidth = 88.0;

  static double navigationWidth(double width) => switch (width) {
        < mobileBreakpoint => 0,
        < expandedBreakpoint => compactRailWidth,
        _ => railWidth,
      };

  static double contentWidth(BuildContext context) {
    final width = MediaQuery.sizeOf(context).width;
    return width - navigationWidth(width);
  }

  static bool compactContent(BuildContext context) =>
      contentWidth(context) < 700;
  static const radiusControl = 2.0;
  static const radiusBadge = 2.0;
  static const barWidth = 3.5; // Standard tactical 3.5px accent bar
  static const akCutSm = 3.0; // 45° chamfer cut small
  static const akCutMd = 6.0; // 45° chamfer cut medium
  static const akCutLg = 10.0; // 45° chamfer cut large

  static const railWidth = 216.0;
  static const contentMaxWidth = 1080.0;

  static const fontFamily = 'Microsoft YaHei UI';
  static const fontFamilyFallback = <String>[
    'Bender',
    'JetBrains Mono',
    'Chakra Petch',
    'Segoe UI',
    'Roboto',
    'sans-serif',
  ];
  static const fontMonoFallback = <String>[
    'JetBrains Mono',
    'Consolas',
    'Liberation Mono',
    fontFamily,
    'monospace',
  ];

  // Condensed display lettering is restricted to Latin captions and numerals.
  static const terminal = TextStyle(
    fontFamily: 'BarlowCondensed',
    fontFamilyFallback: fontFamilyFallback,
    fontWeight: FontWeight.w700,
    color: inkMuted,
    fontSize: 11,
    height: 1.10,
    letterSpacing: 1.1,
  );

  static const pageTitle = TextStyle(
      fontFamily: fontFamily,
      fontFamilyFallback: fontFamilyFallback,
      fontSize: 18,
      fontWeight: FontWeight.w800,
      color: ink,
      height: 1.25,
      letterSpacing: 0.6);
  static const section = TextStyle(
      fontFamily: fontFamily,
      fontFamilyFallback: fontFamilyFallback,
      fontSize: 15,
      fontWeight: FontWeight.w700,
      color: ink,
      height: 1.3,
      letterSpacing: 0.4);
  static const body = TextStyle(
      fontFamily: fontFamily,
      fontFamilyFallback: fontFamilyFallback,
      fontSize: 13,
      color: ink,
      height: 1.55);
  static const small = TextStyle(
      fontFamily: fontFamily,
      fontFamilyFallback: fontFamilyFallback,
      fontSize: 12,
      color: inkMuted,
      height: 1.5);
  static const hint = TextStyle(
      fontSize: 12, color: inkMuted, height: 1.45, letterSpacing: 0.2);

  // Technical PRTS Typography Tokens
  static const akDisplay = TextStyle(
      fontSize: 22,
      fontWeight: FontWeight.w900,
      color: ink,
      letterSpacing: 0.8,
      fontFamilyFallback: fontFamilyFallback);
  static const akOverline = TextStyle(
      fontSize: 9.5,
      fontWeight: FontWeight.w700,
      color: inkMuted,
      letterSpacing: 1.5,
      fontFamilyFallback: fontFamilyFallback);
  static const akBilingualEn = TextStyle(
      fontFamily: 'BarlowCondensed',
      fontSize: 11,
      fontWeight: FontWeight.w700,
      color: yellow,
      letterSpacing: 1.1,
      fontFamilyFallback: fontFamilyFallback);
  static const akCodeId = TextStyle(
      fontSize: 11,
      fontWeight: FontWeight.w700,
      color: cyan,
      letterSpacing: 0.8,
      fontFamily: 'Consolas',
      fontFamilyFallback: fontMonoFallback);

  /// Tabular figures keep columns of changing numbers from shifting.
  static const _tabular = [FontFeature.tabularFigures()];
  static const number = TextStyle(
      fontSize: 12.5,
      fontWeight: FontWeight.w600,
      color: ink,
      letterSpacing: 0.4,
      fontFamily: fontFamily,
      fontFamilyFallback: fontMonoFallback,
      fontFeatures: _tabular);
  static const numberStrong = TextStyle(
      fontSize: 15,
      fontWeight: FontWeight.w700,
      color: ink,
      letterSpacing: 0.5,
      fontFamily: fontFamily,
      fontFamilyFallback: fontMonoFallback,
      fontFeatures: _tabular);

  static ThemeData theme() {
    final base = ThemeData.dark(useMaterial3: true);
    const shape = RoundedRectangleBorder();

    final touch = base.platform == TargetPlatform.android;
    return base.copyWith(
      visualDensity: touch ? VisualDensity.standard : base.visualDensity,
      materialTapTargetSize: touch
          ? MaterialTapTargetSize.padded
          : MaterialTapTargetSize.shrinkWrap,
      focusColor: cyan.withValues(alpha: .22),
      hoverColor: cyan.withValues(alpha: .09),
      appBarTheme: const AppBarThemeData(
        backgroundColor: rail,
        foregroundColor: ink,
        scrolledUnderElevation: 0,
        centerTitle: false,
        titleTextStyle: pageTitle,
      ),
      bottomSheetTheme: const BottomSheetThemeData(
        backgroundColor: surface,
        surfaceTintColor: Colors.transparent,
        shape: BeveledRectangleBorder(
          borderRadius: BorderRadius.only(topRight: Radius.circular(14)),
        ),
      ),
      scaffoldBackgroundColor: background,
      colorScheme: const ColorScheme.dark(
        primary: yellow,
        onPrimary: Color(0xFF111317),
        secondary: cyan,
        onSecondary: Color(0xFF111317),
        surface: surface,
        onSurface: ink,
        primaryContainer: yellowTint,
        onPrimaryContainer: yellow,
        secondaryContainer: cyanTint,
        onSecondaryContainer: cyanNeon,
        surfaceContainer: surfaceElevated,
        surfaceContainerLow: rail,
        surfaceContainerHighest: surfaceElevated,
        outline: inkFaint,
        outlineVariant: hairline,
        error: errorInk,
        onError: background,
        errorContainer: Color(0xFF48242C),
        onErrorContainer: errorInk,
      ),
      textTheme: base.textTheme.apply(
        fontFamily: fontFamily,
        fontFamilyFallback: fontFamilyFallback,
        bodyColor: ink,
        displayColor: ink,
      ),
      navigationBarTheme: NavigationBarThemeData(
        labelTextStyle: WidgetStateProperty.resolveWith((states) => TextStyle(
              fontSize: 12,
              fontWeight: FontWeight.w700,
              color: states.contains(WidgetState.selected) ? yellow : inkMuted,
              fontFamily: fontFamily,
              fontFamilyFallback: fontFamilyFallback,
            )),
        iconTheme: WidgetStateProperty.resolveWith((states) => IconThemeData(
            color:
                states.contains(WidgetState.selected) ? background : inkMuted,
            size: 21)),
      ),
      chipTheme: base.chipTheme.copyWith(
        shape: shape,
        selectedColor: cyanTint,
        disabledColor: idleTint,
        labelStyle: const TextStyle(
            fontFamily: fontFamily,
            fontFamilyFallback: fontFamilyFallback,
            fontSize: 12.5,
            color: ink),
        checkmarkColor: cyan,
        side: const BorderSide(color: hairlineBright),
      ),
      dividerTheme:
          const DividerThemeData(color: hairline, thickness: 1, space: 1),
      iconTheme: const IconThemeData(color: inkMuted, size: 18),
      filledButtonTheme: FilledButtonThemeData(
        style: ButtonStyle(
          backgroundColor: WidgetStateProperty.resolveWith((states) =>
              states.contains(WidgetState.disabled) ? idleTint : yellow),
          foregroundColor: WidgetStateProperty.resolveWith((states) =>
              states.contains(WidgetState.disabled)
                  ? inkFaint
                  : const Color(0xFF111317)),
          elevation: const WidgetStatePropertyAll(0),
          padding: const WidgetStatePropertyAll(
              EdgeInsets.symmetric(horizontal: 18, vertical: 13)),
          minimumSize: const WidgetStatePropertyAll(Size(48, 48)),
          shape: const WidgetStatePropertyAll(shape),
          side: WidgetStateProperty.resolveWith((states) => BorderSide(
              color: states.contains(WidgetState.disabled)
                  ? Colors.transparent
                  : yellowDark,
              width: 0.9)),
          textStyle: const WidgetStatePropertyAll(TextStyle(
              fontFamily: fontFamily,
              fontFamilyFallback: fontFamilyFallback,
              fontSize: 13,
              fontWeight: FontWeight.w800,
              letterSpacing: 0.6)),
        ),
      ),
      outlinedButtonTheme: OutlinedButtonThemeData(
        style: ButtonStyle(
          backgroundColor: const WidgetStatePropertyAll(surface),
          foregroundColor: WidgetStateProperty.resolveWith((states) =>
              states.contains(WidgetState.disabled) ? inkFaint : ink),
          side: WidgetStateProperty.resolveWith((states) => BorderSide(
              color: states.contains(WidgetState.focused)
                  ? cyanNeon
                  : states.contains(WidgetState.hovered)
                      ? yellow
                      : hairlineBright,
              width: states.contains(WidgetState.focused) ? 2 : 1)),
          padding: const WidgetStatePropertyAll(
              EdgeInsets.symmetric(horizontal: 16, vertical: 12)),
          minimumSize: const WidgetStatePropertyAll(Size(48, 48)),
          shape: const WidgetStatePropertyAll(shape),
          textStyle: const WidgetStatePropertyAll(TextStyle(
              fontFamily: fontFamily,
              fontFamilyFallback: fontFamilyFallback,
              fontSize: 13,
              fontWeight: FontWeight.w600)),
        ),
      ),
      textButtonTheme: TextButtonThemeData(
        style: ButtonStyle(
          foregroundColor: WidgetStateProperty.resolveWith((states) =>
              states.contains(WidgetState.disabled) ? inkFaint : cyanNeon),
          textStyle: const WidgetStatePropertyAll(TextStyle(
              fontFamily: fontFamily,
              fontFamilyFallback: fontFamilyFallback,
              fontSize: 13,
              fontWeight: FontWeight.w700)),
          padding: const WidgetStatePropertyAll(
              EdgeInsets.symmetric(horizontal: 12, vertical: 10)),
          minimumSize: const WidgetStatePropertyAll(Size(48, 48)),
          shape: const WidgetStatePropertyAll(shape),
        ),
      ),
      segmentedButtonTheme: SegmentedButtonThemeData(
        style: ButtonStyle(
          backgroundColor: WidgetStateProperty.resolveWith((states) =>
              states.contains(WidgetState.selected) ? yellowTint : surface),
          foregroundColor: WidgetStateProperty.resolveWith((states) =>
              states.contains(WidgetState.selected) ? yellow : inkMuted),
          side: WidgetStateProperty.resolveWith((states) => BorderSide(
              color: states.contains(WidgetState.selected)
                  ? yellow.withValues(alpha: 0.65)
                  : hairline)),
          textStyle: const WidgetStatePropertyAll(TextStyle(
              fontFamily: fontFamily,
              fontFamilyFallback: fontFamilyFallback,
              fontSize: 12.5,
              fontWeight: FontWeight.w700)),
          shape: const WidgetStatePropertyAll(shape),
        ),
      ),
      inputDecorationTheme: InputDecorationTheme(
        isDense: true,
        constraints: BoxConstraints(minHeight: touch ? 48 : 44),
        filled: true,
        fillColor: surface,
        contentPadding:
            const EdgeInsets.symmetric(horizontal: 12, vertical: 13),
        border: OutlineInputBorder(
            borderRadius: BorderRadius.circular(radiusControl),
            borderSide: const BorderSide(color: hairline)),
        enabledBorder: OutlineInputBorder(
            borderRadius: BorderRadius.circular(radiusControl),
            borderSide: const BorderSide(color: hairline)),
        focusedBorder: OutlineInputBorder(
            borderRadius: BorderRadius.circular(radiusControl),
            borderSide: const BorderSide(color: yellow, width: 1.5)),
        labelStyle: small,
        floatingLabelStyle: const TextStyle(
            fontSize: 12, color: yellow, fontWeight: FontWeight.w700),
        hintStyle: hint,
        prefixIconColor: inkFaint,
      ),
      dialogTheme: DialogThemeData(
        backgroundColor: surfaceElevated,
        surfaceTintColor: Colors.transparent,
        shape: BeveledRectangleBorder(
            borderRadius: BorderRadius.circular(akCutMd),
            side: const BorderSide(color: hairlineBright, width: 1.0)),
        titleTextStyle: section,
        contentTextStyle: body,
      ),
      snackBarTheme: SnackBarThemeData(
        backgroundColor: surfaceElevated,
        contentTextStyle: const TextStyle(
            fontFamily: fontFamily,
            fontFamilyFallback: fontFamilyFallback,
            fontSize: 13,
            color: ink),
        behavior: SnackBarBehavior.floating,
        shape: BeveledRectangleBorder(
            borderRadius: BorderRadius.circular(akCutSm),
            side: const BorderSide(color: yellow, width: 1)),
      ),
      progressIndicatorTheme:
          const ProgressIndicatorThemeData(color: yellow, linearMinHeight: 3),
    );
  }
}
