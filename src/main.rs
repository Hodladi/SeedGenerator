//! Bitcoin SeedGenerator — offline BIP39 seed generation for single-sig and
//! multi-sig wallets.
//!
//! Design rules, enforced by construction rather than by convention:
//!
//!   * No secret ever reaches the filesystem. `export` is the only module
//!     that writes files, it runs only when `--export` is passed, and its
//!     API accepts nothing but public key material — the seed type does not
//!     appear in a single signature there. Without `--export` the program
//!     creates no files at all.
//!   * No network. No socket, HTTP or DNS dependency is compiled in.
//!   * No clipboard.
//!   * No secrets in argv or environment variables — both are world-readable
//!     on a typical system and argv persists in shell history.
//!   * Every secret buffer is zeroized on drop, and the process refuses to
//!     dump core.
//!
//! What is printed to the terminal is the complete and only copy the program
//! produces. Everything after that is the operator's responsibility.

mod derive;
mod entropy;
mod export;
mod input;
mod render;
mod seed;
mod security;
mod slip39;

use bitcoin::Network;
use derive::{KeyOrigin, ScriptType};
use entropy::Source;
use seed::Secret;
use std::process::ExitCode;
use zeroize::Zeroizing;

struct Config {
    words: usize,
    source: Source,
    network: Network,
    script: ScriptType,
    account: u32,
    /// `Some((threshold, total))` for multisig, `None` for single-sig.
    quorum: Option<(usize, usize)>,
    /// Generate every cosigner seed on this one machine.
    generate_all: bool,
    passphrase: bool,
    qr: bool,
    verify: bool,
    /// Re-derive from a mnemonic the user already has, instead of generating.
    import: bool,
    /// `Some((threshold, total))` to split the seed into SLIP-39 shares.
    shamir: Option<(u8, u8)>,
    /// Reassemble a seed from SLIP-39 shares instead of generating one.
    recover_shamir: bool,
    /// Directory for watch-only export files. Public data only.
    export: Option<std::path::PathBuf>,
    /// Name used for exported files and the multisig config.
    label: String,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            words: 24,
            source: Source::Os,
            network: Network::Bitcoin,
            script: ScriptType::NativeSegwit,
            account: 0,
            quorum: None,
            generate_all: false,
            passphrase: false,
            qr: false,
            verify: true,
            import: false,
            shamir: None,
            recover_shamir: false,
            export: None,
            label: "wallet".into(),
        }
    }
}

const HELP: &str = "\
Bitcoin SeedGenerator — offline BIP39 seed generation

USAGE:
    seedgen [OPTIONS]

    With no options, an interactive wizard walks through every choice.

OPTIONS:
    --words <12|24>          Mnemonic length                    [default: 24]
    --entropy <SOURCE>       os | dice | both                   [default: os]
    --network <NET>          mainnet | testnet | signet | regtest
    --script <TYPE>          native | nested | legacy | taproot  [default: native]
    --account <N>            BIP44 account index                [default: 0]
    --multisig <M-of-N>      Multisig quorum, e.g. 2-of-3
    --multisig-script <T>    native (P2WSH) | nested (P2SH-P2WSH) [default: native]
    --generate-all           Generate every cosigner seed here (see warning)
    --passphrase             Prompt for a BIP39 passphrase (the '25th word')
    --shamir <M-of-N>        Also split the seed into SLIP-39 shares, e.g. 3-of-5
    --recover-shamir         Rebuild a seed from SLIP-39 shares
    --import                 Verify an existing mnemonic instead of generating
                             (asks about a passphrase; 4-letter prefixes work)
    --export <DIR>           Write watch-only files (public data only)
    --label <NAME>           Name for exported files          [default: wallet]
    --qr                     Show QR codes for public data
    --no-verify              Skip the write-down verification step
    -h, --help               Print this help

ENTROPY
    os      The operating system CSPRNG.
    dice    Physical d6 rolls, SHA-256 extracted. 99 rolls for 256 bits,
            50 for 128. Trusts no random number generator.
    both    The two XOR:ed. Unpredictable unless BOTH sources are broken.

SHAMIR (SLIP-39)
    Splits the seed into N shares of which any M restore it. Fewer than M
    reveal nothing at all — unlike cutting a seed phrase in thirds, which
    leaks a third of it per piece. Shares back up the BIP39 words, so
    recover them here (or with any SLIP-39 tool) and type the words into
    your wallet. Feeding the shares to a Trezor gives a DIFFERENT wallet.

SECURITY
    Nothing is sent over a network or copied to the clipboard. Secrets are
    never accepted as command-line arguments, and never written to disk.
    --export writes public watch-only data only; without it the program
    creates no files at all.
    For meaningful amounts, run this on an airgapped machine that will
    never touch a network again, ideally from an amnesiac live USB.
";

fn main() -> ExitCode {
    let hardening = security::harden();
    security::install_interrupt_wipe();

    let config = match parse_args() {
        Ok(Some(c)) => c,
        Ok(None) => {
            print!("{HELP}");
            return ExitCode::SUCCESS;
        }
        Err(e) => {
            eprintln!("error: {e}\n\nRun `seedgen --help` for usage.");
            return ExitCode::FAILURE;
        }
    };

    render::banner();
    preflight(&hardening);

    let config = match maybe_wizard(config) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::FAILURE;
        }
    };

    match run(&config) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("\n  error: {e}");
            ExitCode::FAILURE
        }
    }
}

/// Report the machine's posture before any secret exists.
///
/// Everything here is advisory. It is shown up front so the operator can
/// abort *before* a seed is generated, rather than discover afterwards that
/// the laptop was on Wi-Fi the whole time.
fn preflight(h: &security::Hardening) {
    render::section("ENVIRONMENT");
    render::field(
        "Core dumps",
        if h.core_dumps_disabled { "disabled" } else { "COULD NOT DISABLE" },
    );
    render::field(
        "Memory lock",
        if h.memory_locked { "active (swap excluded)" } else { "NOT ACTIVE" },
    );

    let nics = security::network_interfaces_up();
    if nics.is_empty() {
        render::field("Network", "no active non-loopback interface");
    } else {
        render::field("Network", &format!("ACTIVE: {}", nics.join(", ")));
    }

    if !h.notes.is_empty() || !nics.is_empty() {
        println!();
        for note in &h.notes {
            render::warn(note);
        }
        if !nics.is_empty() {
            render::warn(
                "This machine is connected to a network. Nothing here transmits \
                 anything, but an airgapped machine is strongly preferred.",
            );
        }
    }
}

fn parse_args() -> Result<Option<Config>, String> {
    let mut config = Config::default();
    let mut multisig_script: Option<ScriptType> = None;
    let mut args = std::env::args().skip(1);

    while let Some(arg) = args.next() {
        let mut value = || {
            args.next()
                .ok_or_else(|| format!("{arg} requires a value"))
        };
        match arg.as_str() {
            "-h" | "--help" => return Ok(None),
            "--words" => {
                config.words = match value()?.as_str() {
                    "12" => 12,
                    "24" => 24,
                    other => return Err(format!("--words must be 12 or 24, got '{other}'")),
                }
            }
            "--entropy" => {
                config.source = match value()?.as_str() {
                    "os" => Source::Os,
                    "dice" => Source::Dice,
                    "both" => Source::Both,
                    other => return Err(format!("unknown entropy source '{other}'")),
                }
            }
            "--network" => {
                config.network = match value()?.as_str() {
                    "mainnet" | "bitcoin" => Network::Bitcoin,
                    "testnet" => Network::Testnet,
                    "signet" => Network::Signet,
                    "regtest" => Network::Regtest,
                    other => return Err(format!("unknown network '{other}'")),
                }
            }
            "--script" => {
                config.script = match value()?.as_str() {
                    "native" => ScriptType::NativeSegwit,
                    "nested" => ScriptType::NestedSegwit,
                    "legacy" => ScriptType::Legacy,
                    "taproot" => ScriptType::Taproot,
                    other => return Err(format!("unknown script type '{other}'")),
                }
            }
            "--account" => {
                let v = value()?;
                config.account = v
                    .parse()
                    .map_err(|_| format!("--account must be a number, got '{v}'"))?;
                // Hardened derivation indices stop at 2^31 - 1; a larger
                // account would panic inside path construction.
                if config.account >= 0x8000_0000 {
                    return Err(format!(
                        "--account must be below 2147483648, got {}",
                        config.account
                    ));
                }
            }
            "--multisig" => {
                let v = value()?;
                config.quorum = Some(parse_multisig_quorum(&v)?);
            }
            "--multisig-script" => {
                multisig_script = Some(match value()?.as_str() {
                    "native" | "p2wsh" => ScriptType::MultisigNativeSegwit,
                    "nested" | "p2sh-p2wsh" => ScriptType::MultisigNestedSegwit,
                    other => return Err(format!("unknown multisig script type '{other}'")),
                });
            }
            "--shamir" => {
                let v = value()?;
                config.shamir = Some(parse_shamir_quorum(&v)?);
            }
            "--recover-shamir" => config.recover_shamir = true,
            "--export" => config.export = Some(std::path::PathBuf::from(value()?)),
            "--label" => config.label = value()?,
            "--generate-all" => config.generate_all = true,
            "--passphrase" => config.passphrase = true,
            "--import" => config.import = true,
            "--qr" => config.qr = true,
            "--no-verify" => config.verify = false,
            other => return Err(format!("unknown option '{other}'")),
        }
    }

    // Multisig implies a BIP48 path; silently keeping BIP84 here would produce
    // a descriptor that no cosigner could reproduce.
    if config.quorum.is_some() {
        config.script = multisig_script.unwrap_or(ScriptType::MultisigNativeSegwit);
    } else {
        if multisig_script.is_some() {
            return Err("--multisig-script only applies with --multisig".into());
        }
        if config.generate_all {
            return Err("--generate-all only applies with --multisig".into());
        }
    }

    // Recovery reads shares and stops; combining it with generation flags
    // would silently ignore one of the two.
    if config.recover_shamir && (config.shamir.is_some() || config.import) {
        return Err("--recover-shamir cannot be combined with --shamir or --import".into());
    }

    Ok(Some(config))
}

/// Parse `"2-of-3"` into `(2, 3)`, with no upper bound on N.
///
/// The bound differs by use: multisig allows 15 cosigners, SLIP-39 allows 16
/// shares. Each caller applies its own limit so the error can name the right
/// concept — reusing one capped parser here is exactly how `--shamir 2-of-16`
/// once failed with a complaint about "cosigners".
fn parse_quorum(s: &str) -> Result<(usize, usize), String> {
    let normalized = s.to_lowercase().replace("of", "-");
    let parts: Vec<&str> = normalized
        .split(['-', '/'])
        .filter(|p| !p.is_empty())
        .collect();
    if parts.len() != 2 {
        return Err(format!("expected a quorum like '2-of-3', got '{s}'"));
    }
    let m: usize = parts[0]
        .trim()
        .parse()
        .map_err(|_| format!("bad threshold in '{s}'"))?;
    let n: usize = parts[1]
        .trim()
        .parse()
        .map_err(|_| format!("bad count in '{s}'"))?;
    if m == 0 || m > n {
        return Err(format!("threshold {m} of {n} is not satisfiable"));
    }
    Ok((m, n))
}

/// Parse and bound a multisig quorum.
fn parse_multisig_quorum(s: &str) -> Result<(usize, usize), String> {
    let (m, n) = parse_quorum(s)?;
    if n > 15 {
        return Err("at most 15 cosigners are supported".into());
    }
    Ok((m, n))
}

/// Parse and bound a SLIP-39 share quorum.
fn parse_shamir_quorum(s: &str) -> Result<(u8, u8), String> {
    let (m, n) = parse_quorum(s)?;
    if m < 2 {
        return Err(
            "a Shamir threshold of 1 gives every share the whole seed; use 2 or more".into(),
        );
    }
    if n > slip39::MAX_SHARE_COUNT as usize {
        return Err(format!(
            "SLIP-39 allows at most {} shares",
            slip39::MAX_SHARE_COUNT
        ));
    }
    Ok((m as u8, n as u8))
}

/// If the user passed no options at all, walk them through the choices.
fn maybe_wizard(config: Config) -> Result<Config, String> {
    if std::env::args().len() > 1 {
        return Ok(config);
    }
    let mut c = config;
    let io_err = |e: std::io::Error| e.to_string();

    render::section("SETUP");

    let mode = input::choose(
        "What are you creating?",
        &[
            "Single-sig wallet (one seed)",
            "Multi-sig wallet (M-of-N cosigners)",
            "Verify an existing seed I already have",
        ],
        0,
    )
    .map_err(io_err)?;

    if mode == 2 {
        c.import = true;
    }

    if mode == 1 {
        let q = input::prompt("Quorum (e.g. 2-of-3): ").map_err(io_err)?;
        c.quorum = Some(parse_multisig_quorum(&q)?);
        c.script = ScriptType::MultisigNativeSegwit;

        // The whole point of multisig is that no single event compromises the
        // wallet. Generating every seed on one machine at one moment
        // reintroduces exactly that single point of failure.
        println!();
        render::warn(
            "Best practice is to generate each cosigner seed on a SEPARATE machine \
             and combine only the xpubs.",
        );
        render::warn(
            "Generating all seeds here means one compromised moment exposes the \
             entire wallet — the risk multisig exists to remove.",
        );
        c.generate_all = input::confirm(
            "Generate all cosigner seeds on this machine anyway?",
            false,
        )
        .map_err(io_err)?;
    } else if mode == 0 {
        let script = input::choose(
            "Address type:",
            &[
                "Native SegWit  bc1q…  (BIP84, recommended)",
                "Taproot        bc1p…  (BIP86)",
                "Nested SegWit  3…     (BIP49, legacy compatibility)",
                "Legacy         1…     (BIP44)",
            ],
            0,
        )
        .map_err(io_err)?;
        c.script = [
            ScriptType::NativeSegwit,
            ScriptType::Taproot,
            ScriptType::NestedSegwit,
            ScriptType::Legacy,
        ][script];
    }

    if !c.import {
        c.words = if input::choose("Mnemonic length:", &["24 words (256-bit)", "12 words (128-bit)"], 0)
            .map_err(io_err)?
            == 0
        {
            24
        } else {
            12
        };

        c.source = match input::choose(
            "Entropy source:",
            &[
                "Operating system CSPRNG (fast, trusts the OS)",
                "Physical dice (trusts nothing, slower)",
                "Both, XOR:ed (safe unless BOTH are broken)",
            ],
            0,
        )
        .map_err(io_err)?
        {
            0 => Source::Os,
            1 => Source::Dice,
            _ => Source::Both,
        };
    }

    let net = input::choose("Network:", &["Mainnet", "Testnet", "Signet", "Regtest"], 0)
        .map_err(io_err)?;
    c.network = [
        Network::Bitcoin,
        Network::Testnet,
        Network::Signet,
        Network::Regtest,
    ][net];

    c.passphrase = input::confirm("Use a BIP39 passphrase (25th word)?", false).map_err(io_err)?;

    if input::confirm("Split the seed into Shamir (SLIP-39) shares?", false).map_err(io_err)? {
        println!();
        println!("  Any M of N shares restore the seed; fewer reveal nothing.");
        println!("  3-of-5 is a common choice. Enter as M-of-N.");
        loop {
            let raw = input::prompt("  Shares (M-of-N): ").map_err(io_err)?;
            match parse_shamir_quorum(&raw) {
                Ok(q) => {
                    c.shamir = Some(q);
                    break;
                }
                Err(e) => render::warn(&e),
            }
        }
    }

    c.qr = input::confirm("Show QR codes for the public keys?", true).map_err(io_err)?;

    Ok(c)
}

fn run(config: &Config) -> Result<(), String> {
    if config.recover_shamir {
        return run_recover_shamir();
    }

    // Import exists to verify a backup, and deriving without a passphrase
    // that the wallet actually uses yields a DIFFERENT wallet with no error
    // — a fingerprint and address that look wrong, leading the operator to
    // conclude their backup is bad. Never let that happen silently: when
    // importing, always ask.
    let mut passphrase_wanted = config.passphrase;
    if config.import && !passphrase_wanted {
        render::section("BIP39 PASSPHRASE");
        println!("  If this wallet uses a passphrase (the '25th word'), it must be");
        println!("  entered here too. Without it the derivation produces a completely");
        println!("  different wallet — and nothing about the result would look wrong.");
        println!();
        passphrase_wanted = input::confirm("Does this wallet use a BIP39 passphrase?", false)
            .map_err(|e| e.to_string())?;
    }

    let passphrase = if passphrase_wanted {
        // The import branch above already printed this heading.
        if !config.import {
            render::section("BIP39 PASSPHRASE");
        }
        collect_passphrase()?
    } else {
        Zeroizing::new(String::new())
    };

    match config.quorum {
        None => run_single_sig(config, &passphrase),
        Some((m, n)) => run_multisig(config, m, n, &passphrase),
    }
}

/// Show the SLIP-39 shares for a freshly generated seed.
///
/// The shares are printed one at a time, with the screen cleared between
/// them, so no two ever appear together — a photograph of the terminal must
/// not be enough to reach the threshold.
fn show_shamir_shares(secret: &Secret, threshold: u8, total: u8) -> Result<(), String> {
    let entropy = secret.entropy();
    let shares = slip39::split(&entropy, b"", threshold, total, 0)?;

    render::section(&format!("SHAMIR SHARES — {threshold} of {total}"));
    println!("  Any {threshold} of these {total} shares rebuild the seed words above.");
    println!("  Any {} or fewer reveal nothing whatsoever.", threshold - 1);
    println!();
    render::warn(
        "These shares back up the BIP39 words. Recover them with this tool \
         (--recover-shamir). Restoring them directly into a Trezor produces a \
         DIFFERENT wallet — that is a property of the standards, not a bug.",
    );
    if secret.passphrase_used() {
        render::warn(
            "Your BIP39 passphrase is NOT in these shares. Whoever collects the \
             threshold still needs it — and so will you.",
        );
    }

    for (i, share) in shares.iter().enumerate() {
        input::prompt(&format!(
            "\n  Press Enter to show share {} of {total}…",
            i + 1
        ))
        .map_err(|e| e.to_string())?;
        render::clear_screen();
        render::banner();
        render::section(&format!("SHARE {} of {total}  ({threshold} needed)", i + 1));

        let words = share.to_mnemonic()?;
        render::mnemonic_grid(&words);

        println!();
        println!("  Write this share down and store it apart from the others.");
        input::prompt("  Press Enter once it is recorded…")
            .map_err(|e| e.to_string())?;
        render::clear_screen();
        render::banner();
    }

    render::section("SHARES COMPLETE");
    println!("  {total} shares recorded. Store them in {total} separate places.");
    println!("  Verify now: run `seedgen --recover-shamir` and enter {threshold} of them.");
    Ok(())
}

/// Rebuild a seed from SLIP-39 shares.
fn run_recover_shamir() -> Result<(), String> {
    render::section("RECOVER FROM SHAMIR SHARES");
    println!("  Enter one share per line. Submit an empty line when done.");
    println!("  The shares themselves say how many are required.");

    // Shares jointly are the seed — they live in zeroized buffers, exactly
    // like the seed they reconstruct.
    let mut collected: Vec<Zeroizing<String>> = Vec::new();
    loop {
        let raw = input::read_hidden(&format!("\n  Share {}: ", collected.len() + 1))
            .map_err(|e| e.to_string())?;
        if raw.trim().is_empty() {
            if collected.is_empty() {
                return Err("no shares entered".into());
            }
            break;
        }

        // Validate immediately: a typo caught now costs one retype, not a
        // confusing failure after every share is in.
        match slip39::Share::from_mnemonic(&raw) {
            Ok(share) => {
                collected.push(Zeroizing::new(raw.trim().to_string()));
                if share.group_count > 1 {
                    // Multi-group sets (Trezor "Super Shamir") need whole
                    // groups, so a flat member-count hint would mislead.
                    println!(
                        "  ✓ share {} accepted — group {} of {}, needs {} share(s) \
                         from this group ({} collected in total)",
                        share.member_index + 1,
                        share.group_index + 1,
                        share.group_count,
                        share.member_threshold,
                        collected.len()
                    );
                } else {
                    println!(
                        "  ✓ share {} of a {}-of-N set accepted ({} so far)",
                        share.member_index + 1,
                        share.member_threshold,
                        collected.len()
                    );
                    // SLIP-39 recovery takes *exactly* the threshold, and a
                    // single-group set can never need more — stop asking.
                    if collected.len() >= share.member_threshold as usize {
                        println!("  Threshold reached — recovering.");
                        break;
                    }
                }
            }
            Err(e) => render::warn(&e),
        }
    }

    let entropy = slip39::combine(&collected, b"")?;
    let secret = Secret::from_entropy(&entropy, "")?;

    render::section("RECOVERED SEED PHRASE");
    render::mnemonic_grid(&secret.words());
    println!();
    render::warn(
        "If this wallet used a BIP39 passphrase, these words alone will not \
         reach your funds. The passphrase was never part of the shares.",
    );
    finish(false)
}

/// Prompt for a passphrase twice and require the two to match.
///
/// A mistyped passphrase produces a valid but *different* wallet, with no
/// error at any point — the funds simply are not where you expect. The
/// confirmation is the only defence.
fn collect_passphrase() -> Result<Zeroizing<String>, String> {
    println!();
    println!("  The passphrase is case- and space-sensitive, and produces a completely");
    println!("  different wallet from the same seed words. If you lose it, the funds are");
    println!("  gone — the seed words alone will NOT recover them. Input is hidden.");
    println!();

    loop {
        let a = input::read_hidden("Passphrase: ").map_err(|e| e.to_string())?;
        let b = input::read_hidden("Confirm:    ").map_err(|e| e.to_string())?;
        if a.as_str() != b.as_str() {
            render::warn("The two entries differ. Try again.");
            continue;
        }
        // An empty passphrase after explicitly asking for one is far more
        // likely a stray Enter than a decision. Silently accepting it would
        // leave the user believing a passphrase protects the wallet when
        // none does.
        if a.is_empty() {
            render::warn("Empty input — NO passphrase will be used.");
            if input::confirm("Continue without a passphrase?", false)
                .map_err(|e| e.to_string())?
            {
                return Ok(a);
            }
            continue;
        }
        return Ok(a);
    }
}

/// Gather entropy according to the configured source.
fn collect_entropy(config: &Config) -> Result<Zeroizing<Vec<u8>>, String> {
    let n = entropy::bytes_for_words(config.words);

    match config.source {
        Source::Os => {
            render::section("ENTROPY");
            render::field("Source", "operating system CSPRNG");
            render::field("Strength", &format!("{} bits", n * 8));
            entropy::from_os(n)
        }
        Source::Dice => {
            render::section("ENTROPY — DICE");
            let rolls = input::read_dice(entropy::dice_rolls_for_bytes(n))
                .map_err(|e| e.to_string())?;
            entropy::from_dice(&rolls, n)
        }
        Source::Both => {
            render::section("ENTROPY — DICE + OS CSPRNG");
            let rolls = input::read_dice(entropy::dice_rolls_for_bytes(n))
                .map_err(|e| e.to_string())?;
            let dice = entropy::from_dice(&rolls, n)?;
            let os = entropy::from_os(n)?;
            entropy::mix(&dice, &os)
        }
    }
}

/// Produce the `Secret` for one wallet, either freshly generated or imported.
fn make_secret(config: &Config, passphrase: &str) -> Result<Secret, String> {
    if config.import {
        render::section("IMPORT EXISTING SEED");
        let labels: Vec<String> = seed::VALID_WORD_COUNTS
            .iter()
            .map(|n| format!("{n} words"))
            .collect();
        let refs: Vec<&str> = labels.iter().map(String::as_str).collect();
        let choice = input::choose("How long is your seed phrase?", &refs, 0)
            .map_err(|e| e.to_string())?;
        let words = input::read_mnemonic_words(seed::VALID_WORD_COUNTS[choice])
            .map_err(|e| e.to_string())?;
        Secret::from_words(&words, passphrase)
    } else {
        let entropy = collect_entropy(config)?;
        Secret::from_entropy(&entropy, passphrase)
    }
}

fn run_single_sig(config: &Config, passphrase: &str) -> Result<(), String> {
    let secret = make_secret(config, passphrase)?;
    let key = KeyOrigin::from_seed(secret.seed_bytes(), config.network, config.script, config.account)?;

    if !config.import {
        show_mnemonic(&secret)?;
    }

    render::section("WALLET");
    render::field("Type", key.script_type.label());
    render::field("Network", &format!("{:?}", config.network));
    render::field("Fingerprint", &key.fingerprint.to_string());
    render::field("Path", &key.path_string());
    if secret.passphrase_used() {
        render::field("Passphrase", "yes — required for recovery");
    }
    println!();
    render::field("First address", &key.first_address()?);

    println!();
    render::wrapped("Extended public key (xpub):", &key.xpub_string());
    render::wrapped("SLIP-132 form:", &key.slip132_string());

    let descriptor = derive::single_sig_descriptor(&key, 0);
    println!();
    render::wrapped("Receive descriptor:", &descriptor);
    render::wrapped("Change descriptor:", &derive::single_sig_descriptor(&key, 1));

    if config.qr {
        render::section("QR — RECEIVE DESCRIPTOR (public data only)");
        render::qr(&descriptor)?;
    }

    if config.verify && !config.import {
        verify_written_down(&secret)?;
    }
    if let Some((m, n)) = config.shamir {
        show_shamir_shares(&secret, m, n)?;
    }
    if let Some(dir) = &config.export {
        let mut wallet = export::WatchOnly::single_sig(&config.label, vec![key])?;
        if config.import {
            // An imported seed may have history; the Core export must ask
            // for a rescan or the balance will show as zero.
            wallet = wallet.imported();
        }
        write_export(wallet, dir)?;
    }
    finish(config.import)
}

/// Write the watch-only export and report exactly what landed on disk.
///
/// Listing the files is not decoration: the operator needs to know precisely
/// which artefacts now exist, since this is the one place the program leaves
/// anything behind.
fn write_export(wallet: export::WatchOnly, dir: &std::path::Path) -> Result<(), String> {
    let written = wallet.write_all(dir)?;
    render::section("WATCH-ONLY EXPORT");
    println!("  Public data only — none of these files can spend.");
    println!();
    for path in &written {
        println!("    {}", path.display());
    }
    println!();
    println!("  Import the descriptor file into Sparrow, Bitcoin Core, Nunchuk or");
    println!("  Specter. Read the README in that directory for the other formats.");
    Ok(())
}

fn run_multisig(
    config: &Config,
    threshold: usize,
    total: usize,
    passphrase: &str,
) -> Result<(), String> {
    render::section(&format!("MULTISIG {threshold}-of-{total}"));
    println!("  Script type: {}", config.script.label());
    println!("  Each cosigner contributes one xpub. Spending needs {threshold} of the {total}.");

    let mut keys: Vec<KeyOrigin> = Vec::with_capacity(total);

    if config.generate_all {
        render::warn("Generating all cosigner seeds on this machine — see the warning above.");
        for i in 1..=total {
            render::section(&format!("COSIGNER {i} of {total}"));
            let secret = make_secret(config, passphrase)?;
            let key = KeyOrigin::from_seed(
                secret.seed_bytes(),
                config.network,
                config.script,
                config.account,
            )?;
            show_mnemonic(&secret)?;
            render::field("Fingerprint", &key.fingerprint.to_string());
            render::wrapped("This cosigner's xpub:", &key.xpub_string());

            if config.verify {
                verify_written_down(&secret)?;
            }
            if let Some((m, n)) = config.shamir {
                show_shamir_shares(&secret, m, n)?;
            }
            keys.push(key);

            // Wipe between cosigners so two seeds are never on screen at once.
            if i < total {
                input::prompt("Press Enter once this seed is written down and stored…")
                    .map_err(|e| e.to_string())?;
                render::clear_screen();
                render::banner();
            }
        }
    } else {
        // Cosigner mode: one seed here, the rest arrive as xpubs from the
        // other machines. The other seeds never exist on this computer.
        render::section("YOUR COSIGNER SEED");
        let secret = make_secret(config, passphrase)?;
        let key = KeyOrigin::from_seed(
            secret.seed_bytes(),
            config.network,
            config.script,
            config.account,
        )?;
        if !config.import {
            show_mnemonic(&secret)?;
        }
        render::field("Fingerprint", &key.fingerprint.to_string());
        render::field("Path", &key.path_string());
        println!();
        render::wrapped("Your xpub — give this to the other cosigners:", &key.xpub_string());
        render::wrapped("SLIP-132 form:", &key.slip132_string());

        if config.qr {
            render::section("QR — YOUR XPUB (public data only)");
            render::qr(&key.xpub_string())?;
        }
        if config.verify && !config.import {
            verify_written_down(&secret)?;
        }
        if let Some((m, n)) = config.shamir {
            show_shamir_shares(&secret, m, n)?;
        }
        keys.push(key);

        render::section("OTHER COSIGNERS");
        println!("  Enter the xpub of each remaining cosigner. These are public keys;");
        println!("  never type another cosigner's seed words into this or any machine.");
        for i in 2..=total {
            let key = read_cosigner_xpub(i, total, config, &keys)?;
            keys.push(key);
        }
    }

    // The descriptor is the wallet. Without it, the seeds alone cannot
    // reconstruct the multisig — this is the single most-lost artefact in
    // multisig setups, and it is not secret.
    render::section("WALLET DESCRIPTOR — BACK THIS UP WITH THE SEEDS");
    let receive = derive::multisig_descriptor(threshold, &keys, 0)?;
    let change = derive::multisig_descriptor(threshold, &keys, 1)?;

    render::field("Quorum", &format!("{threshold}-of-{total}"));
    render::field("Network", &format!("{:?}", config.network));
    render::field("First address", &derive::multisig_first_address(threshold, &keys)?);
    println!();
    render::wrapped("Receive descriptor:", &receive);
    render::wrapped("Change descriptor:", &change);

    println!();
    render::warn(
        "The descriptor is NOT secret, but it IS required. Seeds alone cannot \
         rebuild a multisig wallet — store a copy with every cosigner.",
    );

    if config.qr {
        render::section("QR — RECEIVE DESCRIPTOR (public data only)");
        render::qr(&receive)?;
    }

    if let Some(dir) = &config.export {
        let mut wallet = export::WatchOnly::multisig(&config.label, threshold, keys)?;
        if config.import {
            wallet = wallet.imported();
        }
        write_export(wallet, dir)?;
    }

    finish(config.import)
}

fn read_cosigner_xpub(
    index: usize,
    total: usize,
    config: &Config,
    already: &[KeyOrigin],
) -> Result<KeyOrigin, String> {
    use bitcoin::bip32::{Fingerprint, Xpub};
    use std::str::FromStr;

    loop {
        println!();
        let raw = input::prompt(&format!("Cosigner {index}/{total} xpub: "))
            .map_err(|e| e.to_string())?;
        if raw.is_empty() {
            continue;
        }

        // Accept either the canonical xpub or the SLIP-132 form, since
        // different wallets export different prefixes for the same key.
        let xpub = match Xpub::from_str(&raw) {
            Ok(x) => Ok(x),
            Err(_) => reencode_slip132(&raw).and_then(|s| {
                Xpub::from_str(&s).map_err(|e| format!("not a valid extended public key: {e}"))
            }),
        };

        let xpub = match xpub {
            Ok(x) => x,
            Err(e) => {
                render::warn(&e);
                continue;
            }
        };

        // The xpub encodes which network it was derived for. A tpub pasted
        // into a mainnet setup would otherwise survive into the descriptor —
        // the network check in `multisig_descriptor` compares KeyOrigin
        // fields, which are stamped from config, not from the pasted key.
        let expects_mainnet = config.network == Network::Bitcoin;
        let key_is_mainnet = xpub.network == bitcoin::NetworkKind::Main;
        if key_is_mainnet != expects_mainnet {
            render::warn(&format!(
                "that key is for {}, but this wallet is {:?} — wrong export from the cosigner?",
                if key_is_mainnet { "mainnet" } else { "a test network" },
                config.network
            ));
            continue;
        }

        // An account-level key for the BIP48 path has depth 4. A master or
        // wrong-level xpub would parse fine here, but every cosigner would
        // then derive different addresses and the wallets would never agree.
        let path = config.script.account_path(config.network, config.account);
        let expected_depth = path.len() as u8;
        if xpub.depth != expected_depth {
            render::warn(&format!(
                "that key has depth {} but the {} path needs an account-level key \
                 (depth {}). Export the ACCOUNT xpub from the cosigner's wallet, \
                 not the master key.",
                xpub.depth,
                config.script.label(),
                expected_depth
            ));
            continue;
        }

        // Catch a duplicate immediately — the descriptor functions would
        // reject it later anyway, but at that point every xpub has been
        // typed and the whole ceremony restarts.
        if already.iter().any(|k| k.xpub == xpub) {
            render::warn(
                "that xpub is already part of this wallet — each cosigner \
                 contributes a DIFFERENT key. A repeated key would weaken the quorum.",
            );
            continue;
        }

        let fp = input::prompt(&format!(
            "Cosigner {index}/{total} master fingerprint (8 hex chars): "
        ))
        .map_err(|e| e.to_string())?;
        let fingerprint = match Fingerprint::from_str(&fp) {
            Ok(f) => f,
            Err(e) => {
                render::warn(&format!("invalid fingerprint: {e}"));
                continue;
            }
        };

        // `path` was computed above for the depth check; reuse it.
        return Ok(KeyOrigin {
            fingerprint,
            path,
            xpub,
            script_type: config.script,
            network: config.network,
        });
    }
}

/// Rewrite a SLIP-132 key (`Zpub…`, `zpub…`, …) into the canonical `xpub`
/// form so it can be parsed. Only the four version bytes differ.
///
/// Only the ten registered Bitcoin SLIP-132 versions are accepted. Anything
/// else is refused rather than guessed at: an unknown prefix rewritten to
/// `xpub` would happily parse — a Litecoin `Ltub`, say — and produce a
/// descriptor for a wallet that exists on the wrong chain.
fn reencode_slip132(raw: &str) -> Result<String, String> {
    use bitcoin::base58;

    let decoded = base58::decode_check(raw).map_err(|e| format!("not valid base58: {e}"))?;
    if decoded.len() != 78 {
        return Err("extended key has the wrong length".into());
    }

    // (version, is_mainnet) — the SLIP-132 registry entries for Bitcoin.
    const KNOWN: [([u8; 4], bool); 10] = [
        ([0x04, 0x88, 0xB2, 0x1E], true),  // xpub
        ([0x04, 0x9D, 0x7C, 0xB2], true),  // ypub
        ([0x04, 0xB2, 0x47, 0x46], true),  // zpub
        ([0x02, 0x95, 0xB4, 0x3F], true),  // Ypub
        ([0x02, 0xAA, 0x7E, 0xD3], true),  // Zpub
        ([0x04, 0x35, 0x87, 0xCF], false), // tpub
        ([0x04, 0x4A, 0x52, 0x62], false), // upub
        ([0x04, 0x5F, 0x1C, 0xF6], false), // vpub
        ([0x02, 0x42, 0x89, 0xEF], false), // Upub
        ([0x02, 0x57, 0x54, 0x83], false), // Vpub
    ];

    let version: [u8; 4] = decoded[..4].try_into().expect("length checked above");
    let Some((_, mainnet)) = KNOWN.iter().find(|(v, _)| *v == version) else {
        return Err(format!(
            "unrecognised extended-key version {:02x}{:02x}{:02x}{:02x} — \
             not a Bitcoin xpub/ypub/zpub or testnet equivalent",
            version[0], version[1], version[2], version[3]
        ));
    };

    let mut out = decoded;
    out[..4].copy_from_slice(if *mainnet {
        &[0x04, 0x88, 0xB2, 0x1E] // xpub
    } else {
        &[0x04, 0x35, 0x87, 0xCF] // tpub
    });
    Ok(base58::encode_check(&out))
}

/// Print the mnemonic, then require an explicit acknowledgement.
fn show_mnemonic(secret: &Secret) -> Result<(), String> {
    render::section(&format!("SEED PHRASE — {} WORDS", secret.word_count()));
    println!("  Write these down, in order, on paper or metal. This is the only");
    println!("  copy that will ever exist. Nothing here is saved anywhere.");

    let words = secret.words();
    render::mnemonic_grid(&words);

    if secret.passphrase_used() {
        render::warn("A passphrase is in use. These words alone will NOT recover the wallet.");
    }
    Ok(())
}

/// Ask the operator to read back three randomly chosen words.
///
/// This catches the failure that actually happens in practice: a seed written
/// down wrong, discovered years later when it is needed. Three positions is
/// enough to catch a skipped or transposed line without being tedious.
fn verify_written_down(secret: &Secret) -> Result<(), String> {
    render::section("VERIFY YOUR BACKUP");
    println!("  Answer from your WRITTEN copy, not from the screen. Input is hidden —");
    println!("  these are real seed words and must not land in the terminal's scrollback.");
    let words = secret.words();
    let picks = pick_positions(words.len(), 3)?;

    for pos in picks {
        loop {
            // Hidden input: the answers are actual seed words. Echoing them
            // would put three of them into scrollback, undoing the care taken
            // everywhere else.
            let answer = input::read_hidden(&format!("Word #{}: ", pos + 1))
                .map_err(|e| e.to_string())?;
            // Compare in place — `to_lowercase()` would copy a seed word into
            // an unzeroized allocation.
            if answer.trim().eq_ignore_ascii_case(words[pos]) {
                break;
            }
            render::warn("That does not match. Check your written copy and try again.");
        }
    }
    println!();
    println!("  Backup verified.");
    Ok(())
}

/// Choose `count` distinct positions in `0..len`, using the OS CSPRNG.
fn pick_positions(len: usize, count: usize) -> Result<Vec<usize>, String> {
    let mut picks: Vec<usize> = Vec::new();
    let mut guard = 0;
    while picks.len() < count.min(len) {
        let mut byte = [0u8; 2];
        getrandom::getrandom(&mut byte).map_err(|e| format!("entropy failure: {e}"))?;
        let pos = (u16::from_le_bytes(byte) as usize) % len;
        if !picks.contains(&pos) {
            picks.push(pos);
        }
        guard += 1;
        if guard > 1000 {
            break;
        }
    }
    picks.sort_unstable();
    Ok(picks)
}

/// Final screen: hold, then wipe.
fn finish(was_import: bool) -> Result<(), String> {
    render::section("BEFORE YOU LEAVE");
    if !was_import {
        println!("  · The seed words above exist nowhere else. No file was created.");
        println!("  · Verify the backup by re-running with --import and checking the");
        println!("    fingerprint and first address match what is shown above.");
    }
    println!("  · Scrollback will be cleared, but a terminal that logs sessions to");
    println!("    a file, or a multiplexer with its own buffer, is outside this");
    println!("    program's reach. Close the terminal afterwards.");
    println!();

    input::prompt("Press Enter to wipe the screen and exit…").map_err(|e| e.to_string())?;
    render::clear_screen();
    println!("Screen and scrollback cleared. Secrets zeroized.");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quorum_parsing_accepts_common_spellings() {
        assert_eq!(parse_quorum("2-of-3").unwrap(), (2, 3));
        assert_eq!(parse_quorum("2of3").unwrap(), (2, 3));
        assert_eq!(parse_quorum("2/3").unwrap(), (2, 3));
        assert_eq!(parse_quorum("3-of-5").unwrap(), (3, 5));
        assert_eq!(parse_quorum("1-of-1").unwrap(), (1, 1));
    }

    #[test]
    fn quorum_parsing_rejects_nonsense() {
        assert!(parse_quorum("4-of-3").is_err(), "M > N");
        assert!(parse_quorum("0-of-3").is_err(), "M = 0");
        assert!(parse_quorum("abc").is_err());
        assert!(parse_quorum("2").is_err());
        assert!(parse_quorum("").is_err());
    }

    #[test]
    fn quorum_bounds_differ_between_multisig_and_shamir() {
        // Multisig stops at 15 cosigners; SLIP-39 allows 16 shares. The two
        // limits must not bleed into each other — --shamir 2-of-16 once
        // failed with a complaint about "cosigners".
        assert!(parse_multisig_quorum("2-of-15").is_ok());
        assert!(parse_multisig_quorum("2-of-16").is_err());
        assert_eq!(parse_shamir_quorum("2-of-16").unwrap(), (2, 16));
        assert!(parse_shamir_quorum("2-of-17").is_err());
        // A Shamir threshold of 1 is a copy, not a split.
        assert!(parse_shamir_quorum("1-of-3").is_err());
        // Multisig 1-of-N is unusual but valid script-wise.
        assert!(parse_multisig_quorum("1-of-3").is_ok());
    }

    #[test]
    fn pick_positions_returns_distinct_sorted_indices() {
        let picks = pick_positions(24, 3).unwrap();
        assert_eq!(picks.len(), 3);
        assert!(picks.iter().all(|&p| p < 24));
        let mut sorted = picks.clone();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(sorted, picks, "must be sorted and distinct");
    }

    #[test]
    fn pick_positions_cannot_exceed_available_words() {
        assert_eq!(pick_positions(2, 5).unwrap().len(), 2);
    }

    #[test]
    fn slip132_reencoding_reaches_the_canonical_form() {
        use bitcoin::bip32::Xpub;
        use std::str::FromStr;

        let seed = bip39::Mnemonic::from_entropy(&[0u8; 16]).unwrap().to_seed("");
        let key =
            KeyOrigin::from_seed(&seed, Network::Bitcoin, ScriptType::NativeSegwit, 0).unwrap();

        // A zpub must re-encode to exactly the xpub for the same key.
        let converted = reencode_slip132(&key.slip132_string()).unwrap();
        assert_eq!(converted, key.xpub_string());
        assert!(Xpub::from_str(&converted).is_ok());
    }

    #[test]
    fn slip132_reencoding_preserves_testnet() {
        let seed = bip39::Mnemonic::from_entropy(&[0u8; 16]).unwrap().to_seed("");
        let key =
            KeyOrigin::from_seed(&seed, Network::Testnet, ScriptType::NativeSegwit, 0).unwrap();
        let converted = reencode_slip132(&key.slip132_string()).unwrap();
        assert_eq!(converted, key.xpub_string());
        assert!(converted.starts_with("tpub"));
    }

    #[test]
    fn slip132_reencoding_rejects_garbage() {
        assert!(reencode_slip132("not base58 at all!").is_err());
        assert!(reencode_slip132("xpub123").is_err());
    }

    #[test]
    fn defaults_are_the_conservative_choice() {
        let c = Config::default();
        assert_eq!(c.words, 24, "longest mnemonic by default");
        assert_eq!(c.network, Network::Bitcoin);
        assert_eq!(c.script, ScriptType::NativeSegwit);
        assert!(c.verify, "backup verification on by default");
        assert!(!c.generate_all, "never generate all cosigners unasked");
        assert!(c.quorum.is_none());
    }
}
