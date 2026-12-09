//! Copy to the system clipboard via OSC 52 (write-only, no dependencies).
//!
//! The terminal interprets `ESC ] 52 ; c ; <base64> BEL` as "put <base64> in
//! the clipboard". Works on kitty/alacritty/wezterm/foot/ghostty, passes
//! through tmux/SSH, and is silently ignored where unsupported (xterm, VTE).

use std::io::Write;

/// Copy `text` to the clipboard. Writes to `/dev/tty` when available so a
/// redirected stdout can't swallow the sequence; otherwise falls back to stdout.
pub fn set(text: &str) -> std::io::Result<()> {
    let seq = format!("\x1b]52;c;{}\x07", base64(text.as_bytes()));
    if let Ok(mut tty) = std::fs::OpenOptions::new().write(true).open("/dev/tty") {
        tty.write_all(seq.as_bytes())?;
        tty.flush()?;
    } else {
        let mut out = std::io::stdout();
        out.write_all(seq.as_bytes())?;
        out.flush()?;
    }
    Ok(())
}

/// Standard base64 with no line wrapping (OSC 52 forbids embedded newlines).
fn base64(data: &[u8]) -> String {
    const ALPHA: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = *chunk.get(1).unwrap_or(&0) as u32;
        let b2 = *chunk.get(2).unwrap_or(&0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(ALPHA[(n >> 18) as usize & 63] as char);
        out.push(ALPHA[(n >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 {
            ALPHA[(n >> 6) as usize & 63] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            ALPHA[n as usize & 63] as char
        } else {
            '='
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_vectors() {
        assert_eq!(base64(b""), "");
        assert_eq!(base64(b"f"), "Zg==");
        assert_eq!(base64(b"fo"), "Zm8=");
        assert_eq!(base64(b"foo"), "Zm9v");
        assert_eq!(base64(b"foobar"), "Zm9vYmFy");
        assert_eq!(base64(b"192.168.0.11"), "MTkyLjE2OC4wLjEx");
    }
}
