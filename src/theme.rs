//! Built-in color themes. One static table, zero deps.
//! Colors are truecolor RGB; terminals without truecolor degrade gracefully.

use ratatui::style::Color;

#[derive(Clone, Copy)]
pub struct Theme {
    pub name: &'static str,
    pub bg: Color,
    pub fg: Color,
    /// Brand, keys, active borders.
    pub accent: Color,
    /// Names, highlights, secondary widgets.
    pub accent2: Color,
    pub online: Color,
    pub offline: Color,
    pub warn: Color,
    pub error: Color,
    pub muted: Color,
    pub sel_bg: Color,
    pub sel_fg: Color,
    /// Subtle zebra stripe for table rows.
    pub alt_bg: Color,
}

const fn rgb(hex: u32) -> Color {
    Color::Rgb((hex >> 16) as u8, (hex >> 8) as u8, hex as u8)
}

pub const THEMES: &[Theme] = &[
    Theme {
        name: "midnight",
        bg: rgb(0x0b0e14),
        fg: rgb(0xc8d3f5),
        accent: rgb(0x82aaff),
        accent2: rgb(0xc099ff),
        online: rgb(0xc3e88d),
        offline: rgb(0x636da6),
        warn: rgb(0xffc777),
        error: rgb(0xff757f),
        muted: rgb(0x636da6),
        sel_bg: rgb(0x2f334d),
        sel_fg: rgb(0xffffff),
        alt_bg: rgb(0x11151f),
    },
    Theme {
        name: "dracula",
        bg: rgb(0x282a36),
        fg: rgb(0xf8f8f2),
        accent: rgb(0xbd93f9),
        accent2: rgb(0xff79c6),
        online: rgb(0x50fa7b),
        offline: rgb(0x6272a4),
        warn: rgb(0xf1fa8c),
        error: rgb(0xff5555),
        muted: rgb(0x6272a4),
        sel_bg: rgb(0x44475a),
        sel_fg: rgb(0xf8f8f2),
        alt_bg: rgb(0x2e303e),
    },
    Theme {
        name: "nord",
        bg: rgb(0x2e3440),
        fg: rgb(0xd8dee9),
        accent: rgb(0x88c0d0),
        accent2: rgb(0xb48ead),
        online: rgb(0xa3be8c),
        offline: rgb(0x4c566a),
        warn: rgb(0xebcb8b),
        error: rgb(0xbf616a),
        muted: rgb(0x7b88a1),
        sel_bg: rgb(0x3b4252),
        sel_fg: rgb(0xeceff4),
        alt_bg: rgb(0x333a47),
    },
    Theme {
        name: "gruvbox",
        bg: rgb(0x282828),
        fg: rgb(0xebdbb2),
        accent: rgb(0xfabd2f),
        accent2: rgb(0xfe8019),
        online: rgb(0xb8bb26),
        offline: rgb(0x665c54),
        warn: rgb(0xfe8019),
        error: rgb(0xfb4934),
        muted: rgb(0x928374),
        sel_bg: rgb(0x3c3836),
        sel_fg: rgb(0xfbf1c7),
        alt_bg: rgb(0x2e2c2a),
    },
    Theme {
        name: "catppuccin",
        bg: rgb(0x1e1e2e),
        fg: rgb(0xcdd6f4),
        accent: rgb(0x89b4fa),
        accent2: rgb(0xcba6f7),
        online: rgb(0xa6e3a1),
        offline: rgb(0x585b70),
        warn: rgb(0xf9e2af),
        error: rgb(0xf38ba8),
        muted: rgb(0x6c7086),
        sel_bg: rgb(0x313244),
        sel_fg: rgb(0xcdd6f4),
        alt_bg: rgb(0x232334),
    },
    Theme {
        name: "solarized",
        bg: rgb(0x002b36),
        fg: rgb(0x93a1a1),
        accent: rgb(0x268bd2),
        accent2: rgb(0x6c71c4),
        online: rgb(0x859900),
        offline: rgb(0x586e75),
        warn: rgb(0xb58900),
        error: rgb(0xdc322f),
        muted: rgb(0x586e75),
        sel_bg: rgb(0x073642),
        sel_fg: rgb(0xeee8d5),
        alt_bg: rgb(0x00323e),
    },
    Theme {
        name: "synthwave",
        bg: rgb(0x262335),
        fg: rgb(0xe0d6ff),
        accent: rgb(0xff7edb),
        accent2: rgb(0x36f9f6),
        online: rgb(0x72f1b8),
        offline: rgb(0x848bbd),
        warn: rgb(0xfede5d),
        error: rgb(0xfe4450),
        muted: rgb(0x848bbd),
        sel_bg: rgb(0x34294f),
        sel_fg: rgb(0xffffff),
        alt_bg: rgb(0x2b2740),
    },
    Theme {
        name: "matrix",
        bg: rgb(0x000000),
        fg: rgb(0x00ff41),
        accent: rgb(0x00ff41),
        accent2: rgb(0x39ff14),
        online: rgb(0x00ff41),
        offline: rgb(0x005f15),
        warn: rgb(0xccff00),
        error: rgb(0xff0000),
        muted: rgb(0x008f11),
        sel_bg: rgb(0x003b00),
        sel_fg: rgb(0x00ff41),
        alt_bg: rgb(0x041004),
    },
    Theme {
        name: "paper",
        bg: rgb(0xfaf4ed),
        fg: rgb(0x575279),
        accent: rgb(0x286983),
        accent2: rgb(0x907aa9),
        online: rgb(0x56949f),
        offline: rgb(0x9893a5),
        warn: rgb(0xea9d34),
        error: rgb(0xb4637a),
        muted: rgb(0x9893a5),
        sel_bg: rgb(0xdfdad9),
        sel_fg: rgb(0x575279),
        alt_bg: rgb(0xf2ece4),
    },
    Theme {
        name: "rose-pine",
        bg: rgb(0x232136),
        fg: rgb(0xe0def4),
        accent: rgb(0xc4a7e7),
        accent2: rgb(0x3e8fb0),
        online: rgb(0x9ccfd8),
        offline: rgb(0x6e6a86),
        warn: rgb(0xf6c177),
        error: rgb(0xeb6f92),
        muted: rgb(0x6e6a86),
        sel_bg: rgb(0x403d52),
        sel_fg: rgb(0xe0def4),
        alt_bg: rgb(0x2a273f),
    },
    Theme {
        name: "kanagawa",
        bg: rgb(0x1f1f28),
        fg: rgb(0xdcd7ba),
        accent: rgb(0x7e9cd8),
        accent2: rgb(0x957fb8),
        online: rgb(0x76946a),
        offline: rgb(0x727169),
        warn: rgb(0xff9e3b),
        error: rgb(0xe46876),
        muted: rgb(0x727169),
        sel_bg: rgb(0x223249),
        sel_fg: rgb(0xdcd7ba),
        alt_bg: rgb(0x16161d),
    },
    Theme {
        name: "everforest",
        bg: rgb(0x232a2e),
        fg: rgb(0xd3c6aa),
        accent: rgb(0x7fbbb3),
        accent2: rgb(0xd699b6),
        online: rgb(0xa7c080),
        offline: rgb(0x859289),
        warn: rgb(0xdbbc7f),
        error: rgb(0xe67e80),
        muted: rgb(0x859289),
        sel_bg: rgb(0x3d484d),
        sel_fg: rgb(0xd3c6aa),
        alt_bg: rgb(0x2d353b),
    },
];

pub fn by_name(name: &str) -> Option<&'static Theme> {
    THEMES.iter().find(|t| t.name.eq_ignore_ascii_case(name))
}

/// Blend two colors (`t` = 0 → `a`, `t` = 1 → `b`); used for badge/toast tints.
pub fn mix(a: Color, b: Color, t: f32) -> Color {
    match (a, b) {
        (Color::Rgb(ar, ag, ab), Color::Rgb(br, bg, bb)) => {
            let lerp = |x: u8, y: u8| (x as f32 + (y as f32 - x as f32) * t) as u8;
            Color::Rgb(lerp(ar, br), lerp(ag, bg), lerp(ab, bb))
        }
        _ => a,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lookup() {
        assert!(by_name("nord").is_some());
        assert!(by_name("NORD").is_some());
        assert!(by_name("nope").is_none());
        assert_eq!(THEMES[0].name, "midnight");
    }
}
