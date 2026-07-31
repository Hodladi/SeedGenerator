//! Terminal input.
//!
//! Secrets are never taken as command-line arguments: those land in shell
//! history and are visible to every other process via `ps`. Everything
//! sensitive is read here, from stdin, into a `Zeroizing` buffer.

use std::io::{self, BufRead, Write};
use zeroize::Zeroizing;

pub fn prompt(msg: &str) -> io::Result<String> {
    print!("  {msg}");
    io::stdout().flush()?;
    let mut line = String::new();
    io::stdin().lock().read_line(&mut line)?;
    Ok(line.trim().to_string())
}

/// Like `prompt`, but the input lands in a zeroized buffer.
///
/// For input that is echoed on screen (the user needs to see it) yet still
/// secret-bearing — dice rolls, which in dice-only mode *are* the seed.
fn prompt_zeroized(msg: &str) -> io::Result<Zeroizing<String>> {
    print!("  {msg}");
    io::stdout().flush()?;
    let mut line = Zeroizing::new(String::with_capacity(4096));
    io::stdin().lock().read_line(&mut line)?;
    Ok(Zeroizing::new(line.trim().to_string()))
}

/// Ask a yes/no question. `default_yes` decides what a bare Enter means.
pub fn confirm(msg: &str, default_yes: bool) -> io::Result<bool> {
    let hint = if default_yes { "[Y/n]" } else { "[y/N]" };
    loop {
        let answer = prompt(&format!("{msg} {hint} "))?.to_lowercase();
        match answer.as_str() {
            "" => return Ok(default_yes),
            "y" | "yes" => return Ok(true),
            "n" | "no" => return Ok(false),
            _ => println!("  Please answer y or n."),
        }
    }
}

/// Present a numbered menu and return the chosen index.
pub fn choose(msg: &str, options: &[&str], default: usize) -> io::Result<usize> {
    println!();
    println!("  {msg}");
    for (i, opt) in options.iter().enumerate() {
        let marker = if i == default { "*" } else { " " };
        println!("   {marker} {}) {opt}", i + 1);
    }
    loop {
        let answer = prompt("Choice: ")?;
        if answer.is_empty() {
            return Ok(default);
        }
        match answer.parse::<usize>() {
            Ok(n) if n >= 1 && n <= options.len() => return Ok(n - 1),
            _ => println!("  Enter a number between 1 and {}.", options.len()),
        }
    }
}

/// Read a line without echoing it to the terminal.
///
/// Used for the BIP39 passphrase, so it never appears on screen and cannot be
/// read over a shoulder or captured in a session recording. The terminal's
/// original settings are restored even if reading fails.
#[cfg(unix)]
pub fn read_hidden(msg: &str) -> io::Result<Zeroizing<String>> {
    use std::os::unix::io::AsRawFd;

    let fd = io::stdin().as_raw_fd();
    let mut original: libc::termios = unsafe { std::mem::zeroed() };

    // If stdin is not a terminal (piped input), there is no echo to disable.
    let is_tty = unsafe { libc::isatty(fd) == 1 };
    if is_tty {
        unsafe {
            if libc::tcgetattr(fd, &mut original) != 0 {
                return Err(io::Error::last_os_error());
            }
            let mut quiet = original;
            quiet.c_lflag &= !libc::ECHO;
            if libc::tcsetattr(fd, libc::TCSAFLUSH, &quiet) != 0 {
                return Err(io::Error::last_os_error());
            }
        }
    }

    print!("  {msg}");
    io::stdout().flush()?;
    // Pre-reserve generously: if `read_line` had to grow the String, each
    // reallocation would abandon an unzeroized partial copy of the secret in
    // freed heap. 4 KiB comfortably holds a passphrase or a share mnemonic.
    let mut line = Zeroizing::new(String::with_capacity(4096));
    let result = io::stdin().lock().read_line(&mut line);

    if is_tty {
        // Restore echo unconditionally — leaving a terminal with echo off is
        // an unpleasant thing to do to someone's shell.
        unsafe {
            libc::tcsetattr(fd, libc::TCSAFLUSH, &original);
        }
        println!();
    }
    result?;

    Ok(Zeroizing::new(line.trim_end_matches(['\n', '\r']).to_string()))
}

#[cfg(not(unix))]
pub fn read_hidden(msg: &str) -> io::Result<Zeroizing<String>> {
    // Without termios we cannot suppress echo portably. Say so rather than
    // let the user believe the passphrase was hidden when it was not.
    println!("  ! This platform cannot hide typed input; the passphrase will be visible.");
    let line = prompt(msg)?;
    Ok(Zeroizing::new(line))
}

/// Collect `count` d6 rolls from the user.
///
/// Digits may be entered in any grouping — all at once, or a handful at a
/// time. Anything that is not 1-6 is rejected loudly rather than silently
/// skipped, because a miscounted roll is a weaker seed.
pub fn read_dice(count: usize) -> io::Result<Zeroizing<Vec<u8>>> {
    let mut rolls: Zeroizing<Vec<u8>> = Zeroizing::new(Vec::with_capacity(count));

    println!();
    println!("  Roll a physical six-sided die {count} times and type the results.");
    println!("  You may enter them in batches; only the digits 1-6 are accepted.");
    println!();

    while rolls.len() < count {
        let remaining = count - rolls.len();
        let line =
            prompt_zeroized(&format!("[{:>3}/{count}] rolls, {remaining} left: ", rolls.len()))?;
        if line.is_empty() {
            continue;
        }

        // Dice rolls are the seed in dice-only mode — the batch buffer is
        // zeroized like every other secret.
        let mut batch: Zeroizing<Vec<u8>> = Zeroizing::new(Vec::with_capacity(line.len()));
        let mut bad = None;
        for ch in line.chars().filter(|c| !c.is_whitespace() && *c != ',') {
            match ch.to_digit(10) {
                Some(d @ 1..=6) => batch.push(d as u8),
                _ => {
                    bad = Some(ch);
                    break;
                }
            }
        }

        // Reject the whole batch on any bad character: partially accepting it
        // would leave the user unsure which rolls were recorded.
        match bad {
            Some(ch) => println!("  ! '{ch}' is not a die face (1-6). Batch ignored, re-enter it."),
            None => {
                for &d in batch.iter() {
                    if rolls.len() < count {
                        rolls.push(d);
                    }
                }
            }
        }
    }
    Ok(rolls)
}

/// Resolve one typed token to a BIP39 word.
///
/// Accepts the full word or any unambiguous prefix. BIP39's English list is
/// built so the first four letters identify a word uniquely, which is why a
/// four-letter prefix is always enough — and why metal backup plates only
/// stamp four letters.
///
/// Comparison is done in place: `to_lowercase()` would copy a seed word into
/// an unzeroized allocation.
fn resolve_word(token: &str) -> Option<&'static str> {
    let list = crate::seed::wordlist();

    if let Some(w) = list.iter().find(|w| w.eq_ignore_ascii_case(token)) {
        return Some(w);
    }
    if token.len() >= 4 {
        let mut hits = list.iter().filter(|w| {
            w.len() >= token.len()
                && w.as_bytes()[..token.len()].eq_ignore_ascii_case(token.as_bytes())
        });
        // Only accept a prefix that matches exactly one word.
        if let (Some(w), None) = (hits.next(), hits.next()) {
            return Some(w);
        }
    }
    None
}

/// Read a mnemonic the user already holds, one word at a time.
///
/// Each word is checked against the wordlist as it is entered, so a typo is
/// caught at the word that caused it instead of surfacing as a checksum
/// failure after all 24 are in. Input stays hidden throughout — these are
/// real seed words and must not reach the terminal's scrollback.
///
/// Pasting the whole phrase on one line still works: the prompt takes as
/// many words as it is given.
pub fn read_mnemonic_words(count: usize) -> io::Result<Zeroizing<String>> {
    let mut words: Vec<&'static str> = Vec::with_capacity(count);

    println!();
    println!("  Enter your {count} words, one per line. Input is hidden.");
    println!();
    println!("    · The first 4 letters are enough — 'aban' means 'abandon'.");
    println!("    · Type 'back' to correct the previous word.");
    println!("    · Pasting the whole phrase on one line also works.");
    println!();

    while words.len() < count {
        let raw = read_hidden(&format!("Word {:>2} of {count}: ", words.len() + 1))?;
        let entry = raw.trim();
        if entry.is_empty() {
            continue;
        }
        if entry.eq_ignore_ascii_case("back") {
            match words.pop() {
                Some(_) => println!("  ← removed word {}.", words.len() + 1),
                None => println!("  Nothing to undo yet."),
            }
            continue;
        }

        // Take as many words as this line offers, stopping at the first one
        // that is not a BIP39 word so the position is unambiguous.
        let mut rejected: Option<String> = None;
        let mut extra = 0usize;
        for token in entry.split_whitespace() {
            match resolve_word(token) {
                Some(_) if words.len() == count => extra += 1,
                Some(w) => words.push(w),
                None => {
                    rejected = Some(token.to_string());
                    break;
                }
            }
        }

        if let Some(bad) = rejected {
            // Naming it is safe: it is not a BIP39 word, so it is not part
            // of anyone's seed — and the user cannot fix a typo they cannot
            // see.
            println!("  ! '{bad}' is not a BIP39 word. Check the spelling and re-enter it.");
        }
        if extra > 0 {
            println!(
                "  ! {extra} extra word(s) ignored — you chose a {count}-word phrase. \
                 Type 'back' if the length was wrong."
            );
        }
    }

    let mut phrase = Zeroizing::new(String::with_capacity(count * 9));
    for (i, w) in words.iter().enumerate() {
        if i > 0 {
            phrase.push(' ');
        }
        phrase.push_str(w);
    }
    Ok(phrase)
}

#[cfg(test)]
mod tests {
    // Input functions require a terminal, so the unit tests here cover the
    // pure parsing logic that `read_dice` relies on.

    fn parse_batch(line: &str) -> Result<Vec<u8>, char> {
        let mut out = Vec::new();
        for ch in line.chars().filter(|c| !c.is_whitespace() && *c != ',') {
            match ch.to_digit(10) {
                Some(d @ 1..=6) => out.push(d as u8),
                _ => return Err(ch),
            }
        }
        Ok(out)
    }

    #[test]
    fn dice_batches_ignore_separators() {
        assert_eq!(parse_batch("1 2 3").unwrap(), vec![1, 2, 3]);
        assert_eq!(parse_batch("1,2,3").unwrap(), vec![1, 2, 3]);
        assert_eq!(parse_batch("123456").unwrap(), vec![1, 2, 3, 4, 5, 6]);
    }

    #[test]
    fn dice_batches_reject_invalid_faces() {
        assert_eq!(parse_batch("120").unwrap_err(), '0');
        assert_eq!(parse_batch("7").unwrap_err(), '7');
        assert_eq!(parse_batch("12a").unwrap_err(), 'a');
    }

    #[test]
    fn words_resolve_from_full_spelling_and_case() {
        assert_eq!(super::resolve_word("abandon"), Some("abandon"));
        assert_eq!(super::resolve_word("ABANDON"), Some("abandon"));
        assert_eq!(super::resolve_word("AbOuT"), Some("about"));
        assert_eq!(super::resolve_word("zoo"), Some("zoo"));
    }

    #[test]
    fn four_letter_prefixes_are_unambiguous_across_the_whole_list() {
        // BIP39's English list is constructed so the first four letters
        // identify a word uniquely. If that ever failed, metal backup plates
        // stamped with four letters would be ambiguous too — so assert it
        // over all 2048 rather than trusting the claim.
        for w in crate::seed::wordlist().iter() {
            let prefix: String = w.chars().take(4).collect();
            assert_eq!(
                super::resolve_word(&prefix),
                Some(*w),
                "prefix '{prefix}' did not resolve to '{w}'"
            );
        }
    }

    #[test]
    fn short_or_unknown_tokens_are_refused() {
        // Three letters are ambiguous ("abs" -> absent/absorb/abstract...).
        assert_eq!(super::resolve_word("abs"), None);
        assert_eq!(super::resolve_word("ab"), None);
        assert_eq!(super::resolve_word("xyzzy"), None);
        assert_eq!(super::resolve_word(""), None);
        // A 3-letter word that IS a whole word still resolves exactly.
        assert_eq!(super::resolve_word("zoo"), Some("zoo"));
    }
}
