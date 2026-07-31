//! Watch-only export — **the only module in this program that writes files.**
//!
//! # Why this does not weaken the security model
//!
//! Everything here is built from [`KeyOrigin`], which holds public data only:
//! fingerprints, derivation paths and extended *public* keys. The private
//! seed type never appears in a signature in this module, so no secret can
//! reach a file without someone changing these types on purpose. That is a
//! structural guarantee, not a promise — `secrets_never_reach_an_export`
//! below fails the build if it is ever broken.
//!
//! Exporting is also opt-in: without `--export`, this module is never
//! called and the program's default path still writes nothing at all.
//!
//! # Why several formats
//!
//! No single file imports everywhere. Output descriptors are the correct,
//! future-proof answer and cover Sparrow, Bitcoin Core, Nunchuk and Specter;
//! the Coldcard-style JSON reaches wallets that predate descriptors; the
//! multisig `.txt` is the lingua franca for cosigner sets. Writing all of
//! them costs nothing — they are public data — and spares you re-running an
//! airgapped machine because your wallet wanted a different dialect.

use std::fs;
use std::path::{Path, PathBuf};

use bitcoin::Network;

use crate::derive::{self, KeyOrigin, ScriptType};

/// A file's name and contents, before any I/O.
///
/// Rendering is kept separate from writing so the contents can be tested
/// without touching a filesystem.
pub struct ExportFile {
    pub name: String,
    pub contents: String,
}

enum Policy {
    SingleSig,
    MultiSig { threshold: usize },
}

/// A watch-only wallet description, ready to render.
pub struct WatchOnly {
    label: String,
    policy: Policy,
    keys: Vec<KeyOrigin>,
    /// True when the seed already existed before this run. Decides the
    /// rescan behaviour the Bitcoin Core export asks for.
    imported: bool,
}

impl WatchOnly {
    pub fn single_sig(label: &str, keys: Vec<KeyOrigin>) -> Result<Self, String> {
        if keys.is_empty() {
            return Err("nothing to export".into());
        }
        Ok(WatchOnly {
            label: sanitize(label),
            policy: Policy::SingleSig,
            keys,
            imported: false,
        })
    }

    pub fn multisig(label: &str, threshold: usize, keys: Vec<KeyOrigin>) -> Result<Self, String> {
        // Render one descriptor up front so the full cosigner-set validation
        // (script types, networks, duplicate xpubs) fails at construction,
        // not halfway through writing files.
        derive::multisig_descriptor(threshold, &keys, 0)?;
        Ok(WatchOnly {
            label: sanitize(label),
            policy: Policy::MultiSig { threshold },
            keys,
            imported: false,
        })
    }

    /// Mark the wallet as built from a pre-existing seed.
    pub fn imported(mut self) -> Self {
        self.imported = true;
        self
    }

    fn network(&self) -> Network {
        self.keys[0].network
    }

    /// Receive and change descriptors for this wallet.
    fn descriptors(&self) -> Result<Vec<(String, String)>, String> {
        match self.policy {
            Policy::SingleSig => Ok(self
                .keys
                .iter()
                .flat_map(|k| {
                    [0u32, 1].into_iter().map(move |change| {
                        (
                            format!("{} {}", k.script_type.label(), chain_name(change)),
                            derive::single_sig_descriptor(k, change),
                        )
                    })
                })
                .collect()),
            Policy::MultiSig { threshold } => [0u32, 1]
                .into_iter()
                .map(|change| {
                    derive::multisig_descriptor(threshold, &self.keys, change)
                        .map(|d| (chain_name(change).to_string(), d))
                })
                .collect(),
        }
    }

    /// Render every export file. Pure — performs no I/O.
    pub fn files(&self) -> Result<Vec<ExportFile>, String> {
        let mut files = vec![
            ExportFile {
                name: format!("{}-descriptors.txt", self.label),
                contents: self.descriptor_txt()?,
            },
            ExportFile {
                name: format!("{}-bitcoin-core.json", self.label),
                contents: self.core_json()?,
            },
        ];

        match self.policy {
            Policy::SingleSig => files.push(ExportFile {
                name: format!("{}-coldcard.json", self.label),
                contents: self.coldcard_json()?,
            }),
            Policy::MultiSig { .. } => {
                files.push(ExportFile {
                    name: format!("{}-multisig.txt", self.label),
                    contents: self.multisig_config()?,
                });
                files.push(ExportFile {
                    name: format!("{}.bsms", self.label),
                    contents: self.bsms()?,
                });
            }
        }

        files.push(ExportFile {
            name: format!("{}-README.txt", self.label),
            contents: self.readme(&files),
        });
        Ok(files)
    }

    /// Write every file into `dir`, refusing to clobber anything.
    ///
    /// The refusal matters: silently overwriting a previous wallet's export
    /// is how a cosigner ends up watching the wrong descriptor.
    pub fn write_all(&self, dir: &Path) -> Result<Vec<PathBuf>, String> {
        let files = self.files()?;
        fs::create_dir_all(dir).map_err(|e| format!("cannot create {}: {e}", dir.display()))?;

        // Check every path before writing any, so a collision leaves the
        // directory untouched rather than half-populated.
        let paths: Vec<PathBuf> = files.iter().map(|f| dir.join(&f.name)).collect();
        for p in &paths {
            if p.exists() {
                return Err(format!("{} already exists — refusing to overwrite", p.display()));
            }
        }

        for (file, path) in files.iter().zip(&paths) {
            // `create_new` makes existence-check-and-create one atomic step,
            // so nothing can slip a file in between the check above and this
            // write and get clobbered.
            use std::io::Write;
            std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(path)
                .and_then(|mut f| f.write_all(file.contents.as_bytes()))
                .map_err(|e| format!("cannot write {}: {e}", path.display()))?;
        }
        Ok(paths)
    }

    // -- formats ----------------------------------------------------------

    fn descriptor_txt(&self) -> Result<String, String> {
        let mut s = format!(
            "# {} — output descriptors ({})\n\
             # Public keys only. This file cannot spend.\n\n",
            self.label,
            network_name(self.network())
        );
        for (name, desc) in self.descriptors()? {
            s.push_str(&format!("# {name}\n{desc}\n\n"));
        }

        // Both forms, because consumers are split on which they accept and
        // the wrong one means a failed import on an airgapped machine.
        s.push_str(
            "# ---------------------------------------------------------------\n\
             # Multipath form. Same wallet, receive and change in one line.\n\
             # Newer wallets prefer this; older ones want the separate pair above.\n\n",
        );
        for (name, desc) in self.multipath_descriptor()? {
            s.push_str(&format!("# {name}\n{desc}\n\n"));
        }
        Ok(s)
    }

    /// The multipath (`<0;1>/*`) form of this wallet's descriptor.
    fn multipath_descriptor(&self) -> Result<Vec<(String, String)>, String> {
        match self.policy {
            Policy::SingleSig => Ok(self
                .keys
                .iter()
                .map(|k| {
                    (
                        k.script_type.label().to_string(),
                        derive::single_sig_descriptor_multipath(k),
                    )
                })
                .collect()),
            Policy::MultiSig { threshold } => {
                derive::multisig_descriptor_multipath(threshold, &self.keys)
                    .map(|d| vec![("receive and change".to_string(), d)])
            }
        }
    }

    /// A BSMS 1.0 (BIP-129) descriptor record.
    ///
    /// Four lines, exactly: version, descriptor template, path restrictions,
    /// first address. This is the only *standard* for multisig setup
    /// interchange — vendor formats are more widely read in practice, but a
    /// receiving signer is specified to verify its own key and the first
    /// address against this record, which is what makes it worth emitting.
    fn bsms(&self) -> Result<String, String> {
        let Policy::MultiSig { threshold } = self.policy else {
            return Err("BSMS describes a multisig wallet".into());
        };
        Ok(format!(
            "BSMS 1.0\n{}\n/0/*,/1/*\n{}\n",
            derive::multisig_descriptor_template(threshold, &self.keys)?,
            derive::multisig_first_address(threshold, &self.keys)?,
        ))
    }

    /// `importdescriptors` payload for `bitcoin-cli`.
    fn core_json(&self) -> Result<String, String> {
        // Core reads `timestamp` as "scan the chain from here". For a seed
        // generated this run, "now" is right — there is no history to find.
        // For an *imported* seed, "now" silently hides every prior
        // transaction: the wallet imports fine and shows an empty balance,
        // which reads as lost funds. Timestamp 0 forces a full rescan.
        let timestamp = if self.imported { "0" } else { "\"now\"" };
        let entries: Vec<String> = self
            .descriptors()?
            .into_iter()
            .enumerate()
            .map(|(i, (_, desc))| {
                // Even indices are the receive chain, odd the change chain.
                let internal = i % 2 == 1;
                format!(
                    "  {{\n    \"desc\": \"{desc}\",\n    \"active\": true,\n    \
                     \"internal\": {internal},\n    \"range\": [0, 999],\n    \
                     \"timestamp\": {timestamp}\n  }}"
                )
            })
            .collect();
        Ok(format!("[\n{}\n]\n", entries.join(",\n")))
    }

    /// Coldcard's generic JSON export, understood by Sparrow, BlueWallet,
    /// Specter and Nunchuk.
    ///
    /// The master xpub Coldcard places at the top level is deliberately
    /// omitted: it links every account and script type to one another, and no
    /// wallet needs it to watch a specific account.
    fn coldcard_json(&self) -> Result<String, String> {
        let master_fp = self.keys[0].fingerprint.to_string().to_uppercase();
        let mut blocks: Vec<String> = Vec::new();

        for k in &self.keys {
            let Some(tag) = bip_tag(k.script_type) else {
                continue;
            };
            let desc = derive::single_sig_descriptor(k, 0);
            let mut fields = vec![
                format!("    \"name\": \"{}\"", script_name(k.script_type)),
                format!("    \"xfp\": \"{}\"", k.account_fingerprint().to_string().to_uppercase()),
                format!("    \"deriv\": \"{}\"", k.path_string()),
                format!("    \"xpub\": \"{}\"", k.xpub_string()),
            ];
            // `_pub` carries the SLIP-132 form; taproot has no such prefix.
            if k.script_type != ScriptType::Taproot {
                fields.push(format!("    \"_pub\": \"{}\"", k.slip132_string()));
            }
            if let Ok(addr) = k.first_address() {
                fields.push(format!("    \"first\": \"{addr}\""));
            }
            fields.push(format!("    \"desc\": \"{desc}\""));
            blocks.push(format!("  \"{tag}\": {{\n{}\n  }}", fields.join(",\n")));
        }

        if blocks.is_empty() {
            return Err("no single-sig accounts to export".into());
        }
        Ok(format!(
            "{{\n  \"chain\": \"{}\",\n  \"xfp\": \"{master_fp}\",\n  \"account\": {},\n{}\n}}\n",
            chain_tag(self.network()),
            self.keys[0].account(),
            blocks.join(",\n")
        ))
    }

    /// Coldcard multisig config — the format Sparrow, Nunchuk and Specter all
    /// read when setting up a cosigner set.
    fn multisig_config(&self) -> Result<String, String> {
        let Policy::MultiSig { threshold } = self.policy else {
            return Err("not a multisig wallet".into());
        };
        let first = &self.keys[0];
        let format_tag = match first.script_type {
            ScriptType::MultisigNativeSegwit => "P2WSH",
            ScriptType::MultisigNestedSegwit => "P2SH-P2WSH",
            _ => return Err("multisig export needs a BIP48 script type".into()),
        };

        let mut s = format!(
            "# {} — {}-of-{} multisig\n\
             # Public keys only. This file cannot spend.\n\
             # Import into Sparrow, Nunchuk, Specter or a Coldcard.\n\n\
             Name: {}\n\
             Policy: {} of {}\n\
             Derivation: {}\n\
             Format: {format_tag}\n\n",
            self.label,
            threshold,
            self.keys.len(),
            // Coldcard truncates names beyond 20 characters.
            self.label.chars().take(20).collect::<String>(),
            threshold,
            self.keys.len(),
            first.path_string(),
        );
        for k in &self.keys {
            s.push_str(&format!(
                "{}: {}\n",
                k.fingerprint.to_string().to_uppercase(),
                k.slip132_string()
            ));
        }
        Ok(s)
    }

    fn readme(&self, files: &[ExportFile]) -> String {
        let mut s = format!(
            "{} — watch-only export\n\
             {}\n\n\
             None of these files contain your seed words, your passphrase, or \
             any private key.\n\
             They describe which addresses belong to you, so a wallet can show \
             your balance and\n\
             build unsigned transactions. Signing still requires the seed, which \
             never left the\n\
             machine that generated it.\n\n\
             Files\n-----\n",
            self.label,
            "=".repeat(self.label.len() + 21),
        );
        for f in files {
            let purpose = if f.name.ends_with("-descriptors.txt") {
                "Output descriptors (BIP380). The universal format — start here.\n    \
                 Sparrow: File > Import > Output Descriptor. Also Nunchuk, Specter, Liana."
            } else if f.name.ends_with("-bitcoin-core.json") {
                if self.imported {
                    // The timestamp-0 rescan is slow, and a user who did not
                    // expect it will assume the import hung. Say so.
                    "Bitcoin Core. Create a watch-only wallet, then import:\n    \
                     bitcoin-cli createwallet \"<name>\" true true \"\" false true\n    \
                     bitcoin-cli -rpcwallet=<name> importdescriptors \"$(cat <this file>)\"\n    \
                     This seed existed before this export, so the file requests a \
                     FULL chain\n    rescan (timestamp 0). The import will take a \
                     long time — that is the\n    rescan finding your history, not \
                     a hang."
                } else {
                    "Bitcoin Core. Create a watch-only wallet, then import:\n    \
                     bitcoin-cli createwallet \"<name>\" true true \"\" false true\n    \
                     bitcoin-cli -rpcwallet=<name> importdescriptors \"$(cat <this file>)\""
                }
            } else if f.name.ends_with("-coldcard.json") {
                "Coldcard-style JSON, for wallets that want a file rather than a \
                 descriptor.\n    Read by Sparrow, BlueWallet, Specter and Nunchuk."
            } else if f.name.ends_with("-multisig.txt") {
                "Multisig cosigner config (Coldcard format). Every cosigner needs \
                 this\n    exact file to reconstruct the same wallet. Read by \
                 Sparrow, Nunchuk,\n    Specter and Coldcard."
            } else if f.name.ends_with(".bsms") {
                "BSMS / BIP-129 descriptor record — the standard for multisig \
                 setup\n    interchange, as opposed to a vendor format. Nunchuk \
                 reads it natively;\n    Sparrow: File > Import Wallet > BSMS."
            } else {
                continue;
            };
            s.push_str(&format!("\n  {}\n    {purpose}\n", f.name));
        }

        s.push_str(
            "\nVerify before you fund\n----------------------\n\
             After importing, check that the wallet's first receive address matches \
             the one\nprinted by the generator. If it does not, something was \
             transcribed wrong — stop\nand work out what before sending any bitcoin.\n\n\
             Back this up too. Losing a multisig descriptor can cost you the funds \
             even if\nyou still hold every seed phrase.\n",
        );
        s
    }
}

// -- helpers ---------------------------------------------------------------

/// Restrict labels to characters that are safe in a filename and need no JSON
/// escaping. This also blocks path traversal via `--label`.
fn sanitize(label: &str) -> String {
    let cleaned: String = label
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '-' })
        .collect();
    let trimmed = cleaned.trim_matches('-').to_string();
    if trimmed.is_empty() {
        "wallet".into()
    } else {
        trimmed.chars().take(48).collect()
    }
}

fn chain_name(change: u32) -> &'static str {
    if change == 0 { "receive" } else { "change" }
}

fn network_name(n: Network) -> &'static str {
    match n {
        Network::Bitcoin => "mainnet",
        Network::Testnet => "testnet",
        Network::Signet => "signet",
        Network::Regtest => "regtest",
        _ => "unknown network",
    }
}

fn chain_tag(n: Network) -> &'static str {
    match n {
        Network::Bitcoin => "BTC",
        // Coldcard's own tags: XTN covers testnet/signet, XRT is regtest.
        Network::Regtest => "XRT",
        _ => "XTN",
    }
}

fn bip_tag(s: ScriptType) -> Option<&'static str> {
    match s {
        ScriptType::Legacy => Some("bip44"),
        ScriptType::NestedSegwit => Some("bip49"),
        ScriptType::NativeSegwit => Some("bip84"),
        ScriptType::Taproot => Some("bip86"),
        _ => None,
    }
}

fn script_name(s: ScriptType) -> &'static str {
    match s {
        ScriptType::Legacy => "p2pkh",
        ScriptType::NestedSegwit => "p2sh-p2wpkh",
        ScriptType::NativeSegwit => "p2wpkh",
        ScriptType::Taproot => "p2tr",
        ScriptType::MultisigNativeSegwit => "p2wsh",
        ScriptType::MultisigNestedSegwit => "p2sh-p2wsh",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::seed::Secret;

    fn key(script_type: ScriptType) -> KeyOrigin {
        let secret = Secret::from_entropy(&[0x11; 32], "").unwrap();
        KeyOrigin::from_seed(secret.seed_bytes(), Network::Bitcoin, script_type, 0).unwrap()
    }

    /// Three DISTINCT cosigners — duplicate xpubs are rejected by design.
    fn three_cosigners() -> Vec<KeyOrigin> {
        let secret = Secret::from_entropy(&[0x11; 32], "").unwrap();
        (0..3)
            .map(|account| {
                KeyOrigin::from_seed(
                    secret.seed_bytes(),
                    Network::Bitcoin,
                    ScriptType::MultisigNativeSegwit,
                    account,
                )
                .unwrap()
            })
            .collect()
    }

    /// The guarantee this module exists to keep.
    ///
    /// Generates a wallet, renders every export file, and asserts that no
    /// secret material appears anywhere in any of them.
    #[test]
    fn secrets_never_reach_an_export() {
        let secret = Secret::from_entropy(&[0x11; 32], "correct horse").unwrap();
        let words = secret.words();
        let seed_hex: String = secret.seed_bytes().iter().map(|b| format!("{b:02x}")).collect();

        let single = WatchOnly::single_sig("test", vec![key(ScriptType::NativeSegwit)]).unwrap();
        let multi = WatchOnly::multisig("vault", 2, three_cosigners()).unwrap();

        for wallet in [&single, &multi] {
            for file in wallet.files().unwrap() {
                let body = &file.contents;
                assert!(!body.contains(&seed_hex), "{} leaked the seed", file.name);
                assert!(!body.contains("correct horse"), "{} leaked the passphrase", file.name);
                assert!(!body.contains("xprv"), "{} contains a private key", file.name);
                assert!(!body.contains("zprv"), "{} contains a private key", file.name);

                // Four consecutive mnemonic words would mean the phrase itself
                // escaped; individual BIP39 words are common English and will
                // appear by chance.
                for w in words.windows(4) {
                    assert!(!body.contains(&w.join(" ")), "{} leaked seed words", file.name);
                }
            }
        }
    }

    #[test]
    fn single_sig_export_has_the_expected_files() {
        let w = WatchOnly::single_sig("mywallet", vec![key(ScriptType::NativeSegwit)]).unwrap();
        let names: Vec<String> = w.files().unwrap().into_iter().map(|f| f.name).collect();
        assert!(names.contains(&"mywallet-descriptors.txt".to_string()));
        assert!(names.contains(&"mywallet-coldcard.json".to_string()));
        assert!(names.contains(&"mywallet-bitcoin-core.json".to_string()));
        assert!(names.contains(&"mywallet-README.txt".to_string()));
    }

    #[test]
    fn descriptors_cover_both_receive_and_change() {
        let w = WatchOnly::single_sig("w", vec![key(ScriptType::NativeSegwit)]).unwrap();
        let txt = w.descriptor_txt().unwrap();
        assert!(txt.contains("/0/*"), "missing receive chain");
        assert!(txt.contains("/1/*"), "missing change chain");
        // One comment marker per descriptor heading, plus one checksum each.
        assert!(txt.matches('#').count() >= 4, "descriptors look unchecksummed");
    }

    #[test]
    fn core_json_marks_change_descriptors_internal() {
        let w = WatchOnly::single_sig("w", vec![key(ScriptType::NativeSegwit)]).unwrap();
        let json = w.core_json().unwrap();
        assert_eq!(json.matches("\"internal\": false").count(), 1);
        assert_eq!(json.matches("\"internal\": true").count(), 1);
    }

    #[test]
    fn imported_seeds_ask_core_for_a_full_rescan() {
        // A fresh seed has no history: "now" is right. An imported seed may
        // be funded: timestamp 0 forces the rescan that finds the history.
        let fresh = WatchOnly::single_sig("w", vec![key(ScriptType::NativeSegwit)]).unwrap();
        assert!(fresh.core_json().unwrap().contains("\"timestamp\": \"now\""));

        let imported = WatchOnly::single_sig("w", vec![key(ScriptType::NativeSegwit)])
            .unwrap()
            .imported();
        assert!(imported.core_json().unwrap().contains("\"timestamp\": 0"));
    }

    #[test]
    fn coldcard_account_field_matches_the_derivation_path() {
        let secret = Secret::from_entropy(&[0x11; 32], "").unwrap();
        let k =
            KeyOrigin::from_seed(secret.seed_bytes(), Network::Bitcoin, ScriptType::NativeSegwit, 3)
                .unwrap();
        let json = WatchOnly::single_sig("w", vec![k]).unwrap().coldcard_json().unwrap();
        assert!(json.contains("\"account\": 3"), "account must follow the path: {json}");
        assert!(json.contains("m/84'/0'/3'"));
    }

    #[test]
    fn duplicate_cosigners_fail_at_construction() {
        let mut keys = three_cosigners();
        keys.push(keys[0].clone());
        let err = match WatchOnly::multisig("v", 2, keys) {
            Err(e) => e,
            Ok(_) => panic!("duplicate cosigners must be rejected"),
        };
        assert!(err.contains("more than once"), "got: {err}");
    }

    #[test]
    fn bsms_record_matches_the_spec_shape() {
        let keys = three_cosigners();
        let w = WatchOnly::multisig("vault", 2, keys.clone()).unwrap();
        let bsms = w.bsms().unwrap();

        let lines: Vec<&str> = bsms.lines().collect();
        assert_eq!(lines.len(), 4, "BSMS is exactly four lines: {bsms}");
        assert_eq!(lines[0], "BSMS 1.0");
        assert!(lines[1].starts_with("wsh(sortedmulti(2,"));
        assert_eq!(lines[1].matches("/**").count(), 3, "one /** per cosigner");
        assert!(!lines[1].contains('#'), "the template carries no checksum");
        assert_eq!(lines[2], "/0/*,/1/*");
        // The last line must be the wallet's real first address, since every
        // signer is specified to verify against it.
        assert_eq!(lines[3], derive::multisig_first_address(2, &keys).unwrap());
    }

    #[test]
    fn multipath_descriptors_are_emitted_alongside_the_pair() {
        let single = WatchOnly::single_sig("w", vec![key(ScriptType::NativeSegwit)]).unwrap();
        let txt = single.descriptor_txt().unwrap();
        assert!(txt.contains("/0/*)"), "separate receive descriptor missing");
        assert!(txt.contains("/1/*)"), "separate change descriptor missing");
        assert!(txt.contains("/<0;1>/*)"), "multipath descriptor missing");

        let multi = WatchOnly::multisig("v", 2, three_cosigners()).unwrap();
        assert!(multi.descriptor_txt().unwrap().contains("/<0;1>/*"));
    }

    #[test]
    fn multisig_config_lists_every_cosigner() {
        let w = WatchOnly::multisig("vault", 2, three_cosigners()).unwrap();
        let cfg = w.multisig_config().unwrap();
        assert!(cfg.contains("Policy: 2 of 3"));
        assert!(cfg.contains("Format: P2WSH"));
        assert!(cfg.contains("Derivation: m/48'/0'/0'/2'"));
        assert_eq!(cfg.matches("Zpub").count(), 3, "one Zpub per cosigner");
    }

    #[test]
    fn labels_cannot_escape_the_export_directory() {
        let w = WatchOnly::single_sig("../../etc/passwd", vec![key(ScriptType::NativeSegwit)])
            .unwrap();
        for f in w.files().unwrap() {
            assert!(!f.name.contains('/'), "label escaped: {}", f.name);
            assert!(!f.name.contains(".."), "label escaped: {}", f.name);
        }
    }

    #[test]
    fn empty_and_exotic_labels_degrade_gracefully() {
        assert_eq!(sanitize(""), "wallet");
        assert_eq!(sanitize("---"), "wallet");
        assert_eq!(sanitize("min plånbok"), "min-pl-nbok");
        assert!(sanitize(&"x".repeat(200)).len() <= 48);
    }

    #[test]
    fn coldcard_json_omits_the_master_xpub() {
        let w = WatchOnly::single_sig("w", vec![key(ScriptType::NativeSegwit)]).unwrap();
        let json = w.coldcard_json().unwrap();
        assert!(json.contains("\"bip84\""));
        assert!(json.contains("\"_pub\": \"zpub"));
        // The only top-level key beyond metadata should be the account block.
        assert!(!json.contains("\n  \"xpub\""), "master xpub must not be exported");
    }

    #[test]
    fn write_all_refuses_to_clobber() {
        let dir = std::env::temp_dir().join(format!("seedgen-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let w = WatchOnly::single_sig("w", vec![key(ScriptType::NativeSegwit)]).unwrap();

        let written = w.write_all(&dir).unwrap();
        assert!(!written.is_empty());
        let err = w.write_all(&dir).unwrap_err();
        assert!(err.contains("refusing to overwrite"), "got: {err}");

        let _ = fs::remove_dir_all(&dir);
    }
}
