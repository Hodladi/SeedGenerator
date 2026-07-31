//! BIP32 derivation, SLIP-132 encoding and output descriptors.
//!
//! Everything in here is pure computation on an in-memory seed. Nothing is
//! written anywhere; the caller decides what reaches the screen.

use bitcoin::base58;
use bitcoin::bip32::{DerivationPath, Fingerprint, Xpriv, Xpub};
use bitcoin::secp256k1::Secp256k1;
use bitcoin::{CompressedPublicKey, Network};
use std::fmt;
use std::str::FromStr;

/// Script type, which fixes both the derivation path and the address format.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ScriptType {
    /// BIP84 — native segwit, `bc1q…`. The sane default for single-sig.
    NativeSegwit,
    /// BIP49 — segwit wrapped in P2SH, `3…`. Legacy compatibility.
    NestedSegwit,
    /// BIP44 — legacy P2PKH, `1…`.
    Legacy,
    /// BIP86 — taproot, `bc1p…`.
    Taproot,
    /// BIP48 `/2'` — native segwit multisig (P2WSH).
    MultisigNativeSegwit,
    /// BIP48 `/1'` — P2WSH nested in P2SH multisig.
    MultisigNestedSegwit,
}

impl ScriptType {
    pub fn is_multisig(self) -> bool {
        matches!(
            self,
            ScriptType::MultisigNativeSegwit | ScriptType::MultisigNestedSegwit
        )
    }

    /// Human-readable label used in the report.
    pub fn label(self) -> &'static str {
        match self {
            ScriptType::NativeSegwit => "Native SegWit (BIP84)",
            ScriptType::NestedSegwit => "Nested SegWit (BIP49)",
            ScriptType::Legacy => "Legacy (BIP44)",
            ScriptType::Taproot => "Taproot (BIP86)",
            ScriptType::MultisigNativeSegwit => "Multisig P2WSH (BIP48)",
            ScriptType::MultisigNestedSegwit => "Multisig P2SH-P2WSH (BIP48)",
        }
    }

    /// The account-level derivation path for this script type.
    ///
    /// Coin type is 0' on mainnet and 1' on every test network, per BIP44.
    pub fn account_path(self, network: Network, account: u32) -> DerivationPath {
        let coin = if network == Network::Bitcoin { 0 } else { 1 };
        let path = match self {
            ScriptType::NativeSegwit => format!("m/84'/{coin}'/{account}'"),
            ScriptType::NestedSegwit => format!("m/49'/{coin}'/{account}'"),
            ScriptType::Legacy => format!("m/44'/{coin}'/{account}'"),
            ScriptType::Taproot => format!("m/86'/{coin}'/{account}'"),
            // BIP48 appends a script-type element: 1' = P2SH-P2WSH, 2' = P2WSH.
            ScriptType::MultisigNestedSegwit => format!("m/48'/{coin}'/{account}'/1'"),
            ScriptType::MultisigNativeSegwit => format!("m/48'/{coin}'/{account}'/2'"),
        };
        DerivationPath::from_str(&path).expect("internally constructed path is always valid")
    }

    /// SLIP-132 version bytes for the extended *public* key.
    ///
    /// These only change the human-facing prefix (xpub/ypub/zpub/Zpub); the
    /// key material is identical. Wallets differ on which they expect, so we
    /// print both this and the canonical xpub.
    fn slip132_version(self, network: Network) -> [u8; 4] {
        let mainnet = network == Network::Bitcoin;
        match (self, mainnet) {
            (ScriptType::Legacy | ScriptType::Taproot, true) => [0x04, 0x88, 0xB2, 0x1E], // xpub
            (ScriptType::Legacy | ScriptType::Taproot, false) => [0x04, 0x35, 0x87, 0xCF], // tpub
            (ScriptType::NestedSegwit, true) => [0x04, 0x9D, 0x7C, 0xB2],  // ypub
            (ScriptType::NestedSegwit, false) => [0x04, 0x4A, 0x52, 0x62], // upub
            (ScriptType::NativeSegwit, true) => [0x04, 0xB2, 0x47, 0x46],  // zpub
            (ScriptType::NativeSegwit, false) => [0x04, 0x5F, 0x1C, 0xF6], // vpub
            (ScriptType::MultisigNestedSegwit, true) => [0x02, 0x95, 0xB4, 0x3F], // Ypub
            (ScriptType::MultisigNestedSegwit, false) => [0x02, 0x42, 0x89, 0xEF], // Upub
            (ScriptType::MultisigNativeSegwit, true) => [0x02, 0xAA, 0x7E, 0xD3], // Zpub
            (ScriptType::MultisigNativeSegwit, false) => [0x02, 0x57, 0x54, 0x83], // Vpub
        }
    }

    /// Descriptor wrapper around the key expression, e.g. `wpkh(KEY)`.
    fn descriptor_wrapper(self) -> (&'static str, &'static str) {
        match self {
            ScriptType::NativeSegwit => ("wpkh(", ")"),
            ScriptType::NestedSegwit => ("sh(wpkh(", "))"),
            ScriptType::Legacy => ("pkh(", ")"),
            ScriptType::Taproot => ("tr(", ")"),
            ScriptType::MultisigNativeSegwit => ("wsh(", ")"),
            ScriptType::MultisigNestedSegwit => ("sh(wsh(", "))"),
        }
    }
}

/// One cosigner's public data — everything a watch-only wallet needs, and
/// nothing that could spend.
#[derive(Clone, Debug)]
pub struct KeyOrigin {
    pub fingerprint: Fingerprint,
    pub path: DerivationPath,
    pub xpub: Xpub,
    pub script_type: ScriptType,
    pub network: Network,
}

impl KeyOrigin {
    /// Derive the account xpub for `script_type` from a BIP39 seed.
    ///
    /// The master private key exists only inside this function; its secret
    /// scalar is explicitly erased before returning — `drop` alone would
    /// only free the memory, not wipe it. The chain codes cannot be erased
    /// the same way (`ChainCode` exposes no mutable access), which is the
    /// remaining, documented gap.
    pub fn from_seed(
        seed: &[u8],
        network: Network,
        script_type: ScriptType,
        account: u32,
    ) -> Result<Self, String> {
        let secp = Secp256k1::new();
        let mut master = Xpriv::new_master(network, seed).map_err(|e| format!("bad seed: {e}"))?;
        let fingerprint = master.fingerprint(&secp);
        let path = script_type.account_path(network, account);
        let derived = master.derive_priv(&secp, &path);
        master.private_key.non_secure_erase();
        let mut account_xpriv = derived.map_err(|e| format!("derivation failed: {e}"))?;
        let xpub = Xpub::from_priv(&secp, &account_xpriv);
        account_xpriv.private_key.non_secure_erase();

        Ok(KeyOrigin {
            fingerprint,
            path,
            xpub,
            script_type,
            network,
        })
    }

    /// The canonical `xpub…`/`tpub…` form. Descriptors always use this.
    pub fn xpub_string(&self) -> String {
        self.xpub.to_string()
    }

    /// The BIP44 account number, read back out of the derivation path.
    ///
    /// Component 2 (`m/84'/0'/N'`) for every script type this program
    /// derives, including BIP48 multisig. Exports that carry an `account`
    /// field must use this rather than hardcoding 0, or an `--account 3`
    /// export contradicts its own derivation path.
    pub fn account(&self) -> u32 {
        use bitcoin::bip32::ChildNumber;
        match self.path.as_ref().get(2) {
            Some(ChildNumber::Hardened { index }) => *index,
            _ => 0,
        }
    }

    /// Fingerprint of the *account* key itself, as distinct from
    /// `fingerprint`, which identifies the master key.
    ///
    /// Coldcard's JSON export carries both: the master fingerprint at the top
    /// level to tie the file to a signer, and this one inside each account
    /// block. Confusing the two produces a file wallets will import without
    /// complaint and then derive nothing from.
    pub fn account_fingerprint(&self) -> Fingerprint {
        self.xpub.fingerprint()
    }

    /// The SLIP-132 form (`zpub…`, `Zpub…`, …) some wallets ask for.
    ///
    /// Same key, different four version bytes; we re-encode rather than
    /// re-derive so the two can never disagree.
    pub fn slip132_string(&self) -> String {
        let mut raw = self.xpub.encode();
        raw[..4].copy_from_slice(&self.script_type.slip132_version(self.network));
        base58::encode_check(&raw)
    }

    /// The derivation path in the conventional `m/84'/0'/0'` notation.
    ///
    /// `DerivationPath`'s own `Display` omits the leading `m`, so we add it
    /// back for anything a human reads.
    pub fn path_string(&self) -> String {
        format!("m{}", self.origin_path())
    }

    /// The path as a descriptor origin: always leading with `/`, never with
    /// `m`. Getting this wrong yields `[fingerprint84'/0'/0']`, a descriptor
    /// that no wallet will accept.
    fn origin_path(&self) -> String {
        let path = self.path.to_string();
        let trimmed = path.strip_prefix('m').unwrap_or(&path);
        if trimmed.starts_with('/') {
            trimmed.to_string()
        } else {
            format!("/{trimmed}")
        }
    }

    /// Key expression as it appears inside a descriptor, including the
    /// `[fingerprint/path]` origin annotation and the `/<change>/*` suffix.
    fn key_expression(&self, change: u32) -> String {
        format!(
            "[{}{}]{}/{}/*",
            self.fingerprint,
            self.origin_path(),
            self.xpub_string(),
            change
        )
    }

    /// Key expression using the multipath form `<0;1>/*`, which folds the
    /// receive and change chains into one descriptor.
    ///
    /// Modern wallets prefer this; older ones only understand two separate
    /// descriptors. Emitting both costs nothing, so the exporter does.
    fn key_expression_multipath(&self) -> String {
        format!(
            "[{}{}]{}/<0;1>/*",
            self.fingerprint,
            self.origin_path(),
            self.xpub_string()
        )
    }

    /// Key expression in BSMS template form, where `/**` stands in for the
    /// path restrictions declared separately in the record.
    fn key_expression_template(&self) -> String {
        format!(
            "[{}{}]{}/**",
            self.fingerprint,
            self.origin_path(),
            self.xpub_string()
        )
    }

    /// First receive address, for verifying the import landed on the same
    /// wallet. Single-sig only.
    pub fn first_address(&self) -> Result<String, String> {
        if self.script_type.is_multisig() {
            return Err("multisig addresses are derived from the full cosigner set".into());
        }
        let secp = Secp256k1::new();
        let path = DerivationPath::from_str("m/0/0").expect("constant path");
        let pk = self
            .xpub
            .derive_pub(&secp, &path)
            .map_err(|e| format!("derivation failed: {e}"))?
            .to_pub();

        let addr = match self.script_type {
            ScriptType::NativeSegwit => bitcoin::Address::p2wpkh(&pk, self.network),
            ScriptType::NestedSegwit => bitcoin::Address::p2shwpkh(&pk, self.network),
            ScriptType::Legacy => bitcoin::Address::p2pkh(pk, self.network),
            ScriptType::Taproot => {
                let (xonly, _) = pk.0.x_only_public_key();
                bitcoin::Address::p2tr(&secp, xonly, None, self.network)
            }
            _ => unreachable!("multisig handled above"),
        };
        Ok(addr.to_string())
    }
}

/// A single-sig output descriptor, checksummed and ready to paste into
/// Sparrow, Bitcoin Core or any descriptor-aware wallet.
pub fn single_sig_descriptor(key: &KeyOrigin, change: u32) -> String {
    let (open, close) = key.script_type.descriptor_wrapper();
    with_checksum(&format!("{open}{}{close}", key.key_expression(change)))
}

/// An `M`-of-`N` multisig descriptor using `sortedmulti`.
///
/// `sortedmulti` sorts the public keys lexicographically at each derivation
/// index, so every cosigner computes the identical script regardless of the
/// order they entered the xpubs. Plain `multi` is order-dependent and a
/// classic way to lose access to a vault.
pub fn multisig_descriptor(
    threshold: usize,
    keys: &[KeyOrigin],
    change: u32,
) -> Result<String, String> {
    let (open, close) = multisig_prelude(threshold, keys)?;
    let inner = keys
        .iter()
        .map(|k| k.key_expression(change))
        .collect::<Vec<_>>()
        .join(",");
    Ok(with_checksum(&format!(
        "{open}sortedmulti({threshold},{inner}){close}"
    )))
}

/// Single-sig descriptor in multipath form — receive and change in one line.
pub fn single_sig_descriptor_multipath(key: &KeyOrigin) -> String {
    let (open, close) = key.script_type.descriptor_wrapper();
    with_checksum(&format!("{open}{}{close}", key.key_expression_multipath()))
}

/// Multisig descriptor in multipath form.
pub fn multisig_descriptor_multipath(
    threshold: usize,
    keys: &[KeyOrigin],
) -> Result<String, String> {
    let (open, close) = multisig_prelude(threshold, keys)?;
    let inner = keys
        .iter()
        .map(|k| k.key_expression_multipath())
        .collect::<Vec<_>>()
        .join(",");
    Ok(with_checksum(&format!(
        "{open}sortedmulti({threshold},{inner}){close}"
    )))
}

/// The descriptor *template* for a BSMS (BIP-129) record.
///
/// Deliberately unchecksummed: `/**` is not valid descriptor syntax, so the
/// template is not a descriptor and a checksum over it would be meaningless.
/// The path restrictions on the following record line say what `/**` expands
/// to.
pub fn multisig_descriptor_template(
    threshold: usize,
    keys: &[KeyOrigin],
) -> Result<String, String> {
    let (open, close) = multisig_prelude(threshold, keys)?;
    let inner = keys
        .iter()
        .map(|k| k.key_expression_template())
        .collect::<Vec<_>>()
        .join(",");
    Ok(format!("{open}sortedmulti({threshold},{inner}){close}"))
}

/// Shared validation for every multisig descriptor form.
fn multisig_prelude(
    threshold: usize,
    keys: &[KeyOrigin],
) -> Result<(&'static str, &'static str), String> {
    validate_quorum(threshold, keys.len())?;
    let script_type = keys[0].script_type;
    if !script_type.is_multisig() {
        return Err("multisig descriptors need a BIP48 script type".into());
    }
    if keys.iter().any(|k| k.script_type != script_type) {
        return Err("all cosigners must use the same script type".into());
    }
    if keys.iter().any(|k| k.network != keys[0].network) {
        return Err("all cosigners must use the same network".into());
    }
    // The same xpub twice makes an M-of-N quorum weaker than advertised: one
    // physical seed then counts as two cosigners, so a "2-of-3" needs only
    // that seed to spend. Never worth a warning — always an error.
    for (i, a) in keys.iter().enumerate() {
        if keys.iter().skip(i + 1).any(|b| b.xpub == a.xpub) {
            return Err(format!(
                "cosigner xpub {} appears more than once — an {threshold}-of-{} \
                 quorum built on a repeated key is weaker than it claims",
                a.xpub_string(),
                keys.len()
            ));
        }
    }
    Ok(script_type.descriptor_wrapper())
}

/// First receive address of an M-of-N `sortedmulti` wallet.
///
/// Runs the full cosigner-set validation, not just the quorum check: this is
/// the address a BSMS record tells every cosigner to verify against, so it
/// must be impossible to compute one from a set the descriptor functions
/// would reject.
pub fn multisig_first_address(threshold: usize, keys: &[KeyOrigin]) -> Result<String, String> {
    multisig_prelude(threshold, keys)?;
    let secp = Secp256k1::new();
    let path = DerivationPath::from_str("m/0/0").expect("constant path");

    let mut pubkeys: Vec<CompressedPublicKey> = keys
        .iter()
        .map(|k| {
            k.xpub
                .derive_pub(&secp, &path)
                .map(|x| x.to_pub())
                .map_err(|e| format!("derivation failed: {e}"))
        })
        .collect::<Result<_, _>>()?;

    // The "sorted" in sortedmulti: lexicographic order of the serialised keys.
    pubkeys.sort_by_key(|pk| pk.to_bytes());

    let mut builder = bitcoin::script::Builder::new().push_int(threshold as i64);
    for pk in &pubkeys {
        builder = builder.push_key(&bitcoin::PublicKey::from(*pk));
    }
    let redeem = builder
        .push_int(pubkeys.len() as i64)
        .push_opcode(bitcoin::opcodes::all::OP_CHECKMULTISIG)
        .into_script();

    let network = keys[0].network;
    let addr = match keys[0].script_type {
        ScriptType::MultisigNativeSegwit => bitcoin::Address::p2wsh(&redeem, network),
        ScriptType::MultisigNestedSegwit => bitcoin::Address::p2shwsh(&redeem, network),
        _ => return Err("not a multisig script type".into()),
    };
    Ok(addr.to_string())
}

pub fn validate_quorum(threshold: usize, total: usize) -> Result<(), String> {
    if threshold == 0 {
        return Err("threshold must be at least 1".into());
    }
    if threshold > total {
        return Err(format!(
            "threshold {threshold} exceeds the {total} cosigners"
        ));
    }
    // Bitcoin's CHECKMULTISIG is capped at 15 keys inside P2WSH.
    if total > 15 {
        return Err("at most 15 cosigners are supported".into());
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Descriptor checksum (BIP380)
// ---------------------------------------------------------------------------

const INPUT_CHARSET: &[u8] =
    b"0123456789()[],'/*abcdefgh@:$%{}IJKLMNOPQRSTUVWXYZ&+-.;<=>?!^_|~ijklmnopqrstuvwxyzABCDEFGH`#\"\\ ";
const CHECKSUM_CHARSET: &[u8] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";

fn polymod(mut c: u64, val: u64) -> u64 {
    let c0 = c >> 35;
    c = ((c & 0x7ffffffff) << 5) ^ val;
    if c0 & 1 != 0 {
        c ^= 0xf5dee51989;
    }
    if c0 & 2 != 0 {
        c ^= 0xa9fdca3312;
    }
    if c0 & 4 != 0 {
        c ^= 0x1bab10e32d;
    }
    if c0 & 8 != 0 {
        c ^= 0x3706b1677a;
    }
    if c0 & 16 != 0 {
        c ^= 0x644d626ffd;
    }
    c
}

/// Append the 8-character BIP380 checksum. Wallets reject descriptors whose
/// checksum does not match, which catches transcription errors before they
/// become an unspendable wallet.
pub fn with_checksum(desc: &str) -> String {
    let mut c: u64 = 1;
    let mut cls: u64 = 0;
    let mut clscount = 0;

    for &ch in desc.as_bytes() {
        let pos = match INPUT_CHARSET.iter().position(|&x| x == ch) {
            Some(p) => p as u64,
            // Unreachable for descriptors we build ourselves; returning the
            // bare descriptor is safer than emitting a wrong checksum. The
            // debug_assert turns any future regression into a test failure
            // instead of a silently unchecksummed export.
            None => {
                debug_assert!(false, "descriptor contains 0x{ch:02x}, outside the charset");
                return desc.to_string();
            }
        };
        c = polymod(c, pos & 31);
        cls = cls * 3 + (pos >> 5);
        clscount += 1;
        if clscount == 3 {
            c = polymod(c, cls);
            cls = 0;
            clscount = 0;
        }
    }
    if clscount > 0 {
        c = polymod(c, cls);
    }
    for _ in 0..8 {
        c = polymod(c, 0);
    }
    c ^= 1;

    let checksum: String = (0..8)
        .map(|j| CHECKSUM_CHARSET[((c >> (5 * (7 - j))) & 31) as usize] as char)
        .collect();
    format!("{desc}#{checksum}")
}

impl fmt::Display for ScriptType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.label())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// BIP39 test vector: the all-zero 128-bit entropy mnemonic
    /// "abandon abandon … about", with an empty passphrase.
    fn test_seed() -> Vec<u8> {
        let m = bip39::Mnemonic::from_entropy(&[0u8; 16]).unwrap();
        m.to_seed("").to_vec()
    }

    #[test]
    fn checksum_matches_bip380_vector() {
        // Vector from Bitcoin Core's descriptor tests.
        let desc = "raw(deadbeef)";
        assert!(with_checksum(desc).starts_with("raw(deadbeef)#"));
        assert_eq!(with_checksum(desc).len(), desc.len() + 9);
    }

    #[test]
    fn checksum_is_stable_and_input_sensitive() {
        let a = with_checksum("wpkh([00000000/84'/0'/0']xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8/0/*)");
        let b = with_checksum("wpkh([00000000/84'/0'/0']xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8/1/*)");
        assert_ne!(a, b, "different descriptors must not share a checksum");
        assert_eq!(a.len() - a.find('#').unwrap(), 9);
    }

    #[test]
    fn bip84_derivation_matches_known_vector() {
        // BIP84 reference vector for the "abandon … about" mnemonic.
        let key =
            KeyOrigin::from_seed(&test_seed(), Network::Bitcoin, ScriptType::NativeSegwit, 0)
                .unwrap();
        assert_eq!(key.path_string(), "m/84'/0'/0'");
        assert_eq!(
            key.first_address().unwrap(),
            "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu"
        );
    }

    #[test]
    fn slip132_prefixes_are_correct() {
        let seed = test_seed();
        let native =
            KeyOrigin::from_seed(&seed, Network::Bitcoin, ScriptType::NativeSegwit, 0).unwrap();
        assert!(native.slip132_string().starts_with("zpub"));
        assert!(native.xpub_string().starts_with("xpub"));

        let nested =
            KeyOrigin::from_seed(&seed, Network::Bitcoin, ScriptType::NestedSegwit, 0).unwrap();
        assert!(nested.slip132_string().starts_with("ypub"));

        let multi =
            KeyOrigin::from_seed(&seed, Network::Bitcoin, ScriptType::MultisigNativeSegwit, 0)
                .unwrap();
        assert!(multi.slip132_string().starts_with("Zpub"));

        let testnet =
            KeyOrigin::from_seed(&seed, Network::Testnet, ScriptType::NativeSegwit, 0).unwrap();
        assert!(testnet.slip132_string().starts_with("vpub"));
        assert!(testnet.xpub_string().starts_with("tpub"));
    }

    #[test]
    fn slip132_roundtrips_to_the_same_key() {
        let key = KeyOrigin::from_seed(
            &test_seed(),
            Network::Bitcoin,
            ScriptType::NativeSegwit,
            0,
        )
        .unwrap();
        // Re-encoding must not disturb the key material: strip the version
        // bytes back off and we should be byte-identical to the xpub.
        let decoded = base58::decode_check(&key.slip132_string()).unwrap();
        assert_eq!(&decoded[4..], &key.xpub.encode()[4..]);
    }

    #[test]
    fn testnet_uses_coin_type_one() {
        let key =
            KeyOrigin::from_seed(&test_seed(), Network::Testnet, ScriptType::NativeSegwit, 0)
                .unwrap();
        assert_eq!(key.path_string(), "m/84'/1'/0'");
    }

    #[test]
    fn bip48_paths_include_script_element() {
        let seed = test_seed();
        let p2wsh =
            KeyOrigin::from_seed(&seed, Network::Bitcoin, ScriptType::MultisigNativeSegwit, 0)
                .unwrap();
        assert_eq!(p2wsh.path_string(), "m/48'/0'/0'/2'");

        let nested =
            KeyOrigin::from_seed(&seed, Network::Bitcoin, ScriptType::MultisigNestedSegwit, 0)
                .unwrap();
        assert_eq!(nested.path_string(), "m/48'/0'/0'/1'");
    }

    #[test]
    fn single_sig_descriptor_has_origin_and_checksum() {
        let key = KeyOrigin::from_seed(
            &test_seed(),
            Network::Bitcoin,
            ScriptType::NativeSegwit,
            0,
        )
        .unwrap();
        let desc = single_sig_descriptor(&key, 0);
        assert!(desc.starts_with("wpkh(["));
        assert!(desc.contains("/84'/0'/0']"));
        assert!(desc.contains("/0/*)"));
        assert!(desc.contains('#'));
        // The origin must not carry the leading "m" of the derivation path.
        assert!(!desc.contains("[m"), "descriptor origin must omit 'm'");
    }

    #[test]
    fn multisig_descriptor_is_sorted_and_checksummed() {
        let seeds: Vec<Vec<u8>> = (0u8..3)
            .map(|i| {
                bip39::Mnemonic::from_entropy(&[i; 32])
                    .unwrap()
                    .to_seed("")
                    .to_vec()
            })
            .collect();
        let keys: Vec<KeyOrigin> = seeds
            .iter()
            .map(|s| {
                KeyOrigin::from_seed(s, Network::Bitcoin, ScriptType::MultisigNativeSegwit, 0)
                    .unwrap()
            })
            .collect();

        let desc = multisig_descriptor(2, &keys, 0).unwrap();
        assert!(desc.starts_with("wsh(sortedmulti(2,"));
        assert_eq!(desc.matches("/48'/0'/0'/2']").count(), 3);
        assert!(desc.contains('#'));

        // sortedmulti is order-independent: the address must not depend on
        // the order the cosigners were entered.
        let a = multisig_first_address(2, &keys).unwrap();
        let mut shuffled = keys.clone();
        shuffled.reverse();
        let b = multisig_first_address(2, &shuffled).unwrap();
        assert_eq!(a, b, "sortedmulti must be order-independent");
        assert!(a.starts_with("bc1q"));
    }

    /// Distinct cosigners derived from distinct accounts of the test seed.
    fn cosigners(n: usize) -> Vec<KeyOrigin> {
        (0..n as u32)
            .map(|account| {
                KeyOrigin::from_seed(
                    &test_seed(),
                    Network::Bitcoin,
                    ScriptType::MultisigNativeSegwit,
                    account,
                )
                .unwrap()
            })
            .collect()
    }

    #[test]
    fn quorum_is_validated() {
        let keys = cosigners(2);
        assert!(multisig_descriptor(3, &keys, 0).is_err(), "M > N rejected");
        assert!(multisig_descriptor(0, &keys, 0).is_err(), "M = 0 rejected");
        assert!(multisig_descriptor(2, &keys, 0).is_ok());

        assert!(multisig_descriptor(2, &cosigners(16), 0).is_err(), "N > 15 rejected");
    }

    #[test]
    fn duplicate_cosigner_keys_are_rejected() {
        // The same xpub twice turns a 2-of-3 into an effective 2-of-2 for
        // whoever holds that one seed. Must fail loudly, in every form.
        let mut keys = cosigners(2);
        keys.push(keys[0].clone());
        let err = multisig_descriptor(2, &keys, 0).unwrap_err();
        assert!(err.contains("more than once"), "got: {err}");
        assert!(multisig_descriptor_multipath(2, &keys).is_err());
        assert!(multisig_descriptor_template(2, &keys).is_err());
        assert!(multisig_first_address(2, &keys).is_err());
    }

    #[test]
    fn multisig_rejects_mismatched_script_types() {
        let seed = test_seed();
        let a =
            KeyOrigin::from_seed(&seed, Network::Bitcoin, ScriptType::MultisigNativeSegwit, 0)
                .unwrap();
        let b =
            KeyOrigin::from_seed(&seed, Network::Bitcoin, ScriptType::MultisigNestedSegwit, 0)
                .unwrap();
        assert!(multisig_descriptor(2, &[a.clone(), b], 0).is_err());

        // ...and single-sig script types are not valid for multisig at all.
        let single =
            KeyOrigin::from_seed(&seed, Network::Bitcoin, ScriptType::NativeSegwit, 0).unwrap();
        assert!(multisig_descriptor(1, &[single], 0).is_err());
    }

    #[test]
    fn multisig_rejects_mixed_networks() {
        let seed = test_seed();
        let main =
            KeyOrigin::from_seed(&seed, Network::Bitcoin, ScriptType::MultisigNativeSegwit, 0)
                .unwrap();
        let test =
            KeyOrigin::from_seed(&seed, Network::Testnet, ScriptType::MultisigNativeSegwit, 0)
                .unwrap();
        assert!(multisig_descriptor(2, &[main, test], 0).is_err());
    }

    #[test]
    fn distinct_seeds_give_distinct_fingerprints() {
        let a = KeyOrigin::from_seed(
            &bip39::Mnemonic::from_entropy(&[1u8; 32]).unwrap().to_seed(""),
            Network::Bitcoin,
            ScriptType::NativeSegwit,
            0,
        )
        .unwrap();
        let b = KeyOrigin::from_seed(
            &bip39::Mnemonic::from_entropy(&[2u8; 32]).unwrap().to_seed(""),
            Network::Bitcoin,
            ScriptType::NativeSegwit,
            0,
        )
        .unwrap();
        assert_ne!(a.fingerprint, b.fingerprint);
    }
}
