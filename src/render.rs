//! Terminal presentation.
//!
//! The screen is the only output channel this program has. There is no file
//! writing, no clipboard access and no network anywhere in the binary, so
//! what is rendered here is the complete set of places a secret ever goes.

use qrcode::render::unicode;
use qrcode::{EcLevel, QrCode};

const WIDTH: usize = 74;

pub fn banner() {
    println!();
    println!("  ┌{}┐", "─".repeat(WIDTH));
    println!("  │{:^WIDTH$}│", "BITCOIN SEEDGENERATOR");
    println!("  │{:^WIDTH$}│", "offline BIP39 seed generation — nothing is ever written to disk");
    println!("  └{}┘", "─".repeat(WIDTH));
}

pub fn section(title: &str) {
    println!();
    println!("  ── {title} {}", "─".repeat(WIDTH.saturating_sub(title.len() + 4)));
}

pub fn field(label: &str, value: &str) {
    println!("  {label:<14} {value}");
}

/// Long values (xpubs, descriptors) wrapped so they stay readable and
/// transcribable at any terminal width.
pub fn wrapped(label: &str, value: &str) {
    println!("  {label}");
    for chunk in chunks(value, WIDTH - 4) {
        println!("      {chunk}");
    }
}

fn chunks(s: &str, n: usize) -> Vec<String> {
    let chars: Vec<char> = s.chars().collect();
    chars.chunks(n).map(|c| c.iter().collect()).collect()
}

/// Render the mnemonic as a numbered grid.
///
/// Numbering matters: BIP39 word order is part of the secret, and a seed
/// written down out of order is a seed lost.
pub fn mnemonic_grid(words: &[&str]) {
    let rows = words.len().div_ceil(3);
    println!();
    for r in 0..rows {
        let mut line = String::from("   ");
        for c in 0..3 {
            if let Some(w) = words.get(r + c * rows) {
                line.push_str(&format!("  {:>2}. {:<12}", r + c * rows + 1, w));
            }
        }
        println!("{line}");
    }
    println!();
}

/// Render a QR code using unicode half-blocks.
///
/// Used for xpubs and descriptors — public data. Seeds are deliberately never
/// offered as a QR: a phone camera pointed at a seed phrase is the most common
/// way an airgap gets broken.
pub fn qr(data: &str) -> Result<(), String> {
    let code = QrCode::with_error_correction_level(data, EcLevel::M)
        .map_err(|e| format!("QR encoding failed: {e}"))?;
    let image = code
        .render::<unicode::Dense1x2>()
        .quiet_zone(true)
        .module_dimensions(1, 1)
        .build();
    for line in image.lines() {
        println!("   {line}");
    }
    Ok(())
}

/// Clear the screen *and* the scrollback buffer.
///
/// `2J` clears the visible screen; `3J` clears the terminal's saved scrollback
/// so scrolling up cannot bring the seed back. This is best-effort — a
/// terminal emulator that logs sessions to a file, or a multiplexer like tmux
/// with its own scrollback, is outside our reach. That caveat is stated in the
/// exit warning rather than papered over.
pub fn clear_screen() {
    print!("\x1b[3J\x1b[2J\x1b[H");
    use std::io::Write;
    let _ = std::io::stdout().flush();
}

pub fn warn(msg: &str) {
    println!("  !  {msg}");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chunks_split_without_losing_characters() {
        let s = "abcdefghij";
        let parts = chunks(s, 4);
        assert_eq!(parts, vec!["abcd", "efgh", "ij"]);
        assert_eq!(parts.concat(), s);
    }

    #[test]
    fn chunks_handle_short_and_empty_input() {
        assert_eq!(chunks("ab", 8), vec!["ab"]);
        assert!(chunks("", 8).is_empty());
    }

    #[test]
    fn qr_encodes_a_descriptor_sized_payload() {
        let payload = format!("wpkh([00000000/84'/0'/0']{}/0/*)#abcdefgh", "x".repeat(111));
        assert!(qr(&payload).is_ok());
    }
}
