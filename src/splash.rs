//! Startup splash art for the TUI: pure data + width selection, no rendering.
//! The TUI themes it, centers it, and owns the dismiss/timeout behavior.
//!
//! Two sizes of the same wordmark: a wide block-only font (62 columns, for
//! roomy terminals) and a compact ANSI-Shadow style logo (30 columns).
//! Very narrow screens fall back to a wordmark in the TUI.

/// Block-letter "IPAM" logo ("ANSI Shadow" style), 6 rows × 30 cols.
pub const ART: &[&str] = &[
    "██╗██████╗  █████╗ ███╗   ███╗",
    "██║██╔══██╗██╔══██╗████╗ ████║",
    "██║██████╔╝███████║██╔████╔██║",
    "██║██╔═══╝ ██╔══██║██║╚██╔╝██║",
    "██║██║     ██║  ██║██║ ╚═╝ ██║",
    "╚═╝╚═╝     ╚═╝  ╚═╝╚═╝     ╚═╝",
];

/// Wide block-only "IPAM" logo, 10 rows × 62 cols. Strokes are 2 cells thick
/// and diagonals overlap their neighbours row-to-row, so every letter is
/// one connected piece (no floating segments).
pub const ART_WIDE: &[&str] = &[
    " ██████    ██████████           ███        ███████     ███████",
    " ██████    ██████████          █████       ████████   ████████",
    "   ██      ██      ██         ██   ██      ██  ██       ██  ██",
    "   ██      ██      ██         ██   ██      ██   ██     ██   ██",
    "   ██      ██      ██        ██     ██     ██    ██   ██    ██",
    "   ██      ██████████        ██     ██     ██     ██ ██     ██",
    "   ██      ██████████        █████████     ██      ███      ██",
    "   ██      ██                █████████     ██               ██",
    " ██████    ██                ██     ██     ██               ██",
    " ██████    ██                ██     ██     ██               ██",
];

pub const TAGLINE: &str = "tiny IPAM for your LAN — scan · name · reserve · wake";
pub const HINT: &str = "press any key or click to continue";

/// Width of [`ART`] in terminal cells (every glyph here is single-width).
pub fn width() -> usize {
    ART.iter().map(|l| l.chars().count()).max().unwrap_or(0)
}

/// Width of [`ART_WIDE`] in terminal cells.
pub const WIDE_WIDTH: usize = 62;

/// Art sized for a terminal `cols` wide. The margin leaves room for the
/// TUI's drop shadow (extends 2 cells right of the art) plus breathing
/// room. Wide when it fits, compact otherwise; `None` when even the compact
/// art doesn't fit (the TUI falls back to a wordmark then).
pub fn art_for_width(cols: u16) -> Option<Vec<String>> {
    let cols = cols as usize;
    if cols >= WIDE_WIDTH + 4 {
        Some(ART_WIDE.iter().map(|l| l.to_string()).collect())
    } else if cols >= width() + 4 {
        Some(ART.iter().map(|l| l.to_string()).collect())
    } else {
        None
    }
}

/// Circuit-trace rule `width` cells wide: a line of `─` with node diamonds
/// at both ends and the centre, dots at the quarter points — the flourish
/// under the logo. Degenerate widths just collapse the nodes together.
pub fn rule(width: usize) -> String {
    if width == 0 {
        return String::new();
    }
    let mut chars = vec!['─'; width];
    for i in 0..=4 {
        chars[i * (width - 1) / 4] = if i % 2 == 0 { '◆' } else { '●' };
    }
    chars.into_iter().collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn art_is_rectangular_and_clean() {
        assert_eq!(ART.len(), 6);
        assert_eq!(width(), 30);
        for line in ART {
            assert_eq!(line.chars().count(), width(), "ragged row: {line:?}");
            assert_eq!(*line, line.trim_end(), "trailing space: {line:?}");
        }
    }

    #[test]
    fn wide_art_is_rectangular_and_clean() {
        assert_eq!(ART_WIDE.len(), 10);
        for line in ART_WIDE {
            assert_eq!(line.chars().count(), WIDE_WIDTH, "ragged row: {line:?}");
            assert_eq!(*line, line.trim_end(), "trailing space: {line:?}");
        }
    }

    #[test]
    fn width_thresholds() {
        // wide needs 66 cols, compact needs 34 (art + shadow margin), below
        // that the TUI wordmark takes over
        let wide = art_for_width(130).expect("130 cols fits the wide art");
        assert_eq!(wide.len(), ART_WIDE.len());
        assert_eq!(wide[0].chars().count(), WIDE_WIDTH);
        assert_eq!(art_for_width(66).unwrap()[0].chars().count(), WIDE_WIDTH);
        assert_eq!(art_for_width(65).unwrap()[0].chars().count(), width());
        assert_eq!(art_for_width(34).unwrap()[0].chars().count(), width());
        assert!(art_for_width(33).is_none());
        assert!(art_for_width(0).is_none());
    }

    #[test]
    fn rule_shape() {
        assert_eq!(rule(0), "");
        assert_eq!(rule(1), "◆");
        let r = rule(65);
        let chars: Vec<char> = r.chars().collect();
        assert_eq!(chars.len(), 65);
        assert_eq!(chars[0], '◆');
        assert_eq!(chars[64], '◆');
        assert_eq!(chars[32], '◆');
        assert_eq!(chars[16], '●');
        assert_eq!(chars[48], '●');
        assert!(chars.iter().all(|c| matches!(c, '◆' | '●' | '─')));
    }
}
