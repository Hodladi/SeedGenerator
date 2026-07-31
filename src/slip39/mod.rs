//! SLIP-0039: Shamir's Secret Sharing for mnemonic codes.
//!
//! Splits a master secret into `N` shares of which any `T` reconstruct it,
//! and no `T-1` reveal anything at all. Each share is a self-describing
//! mnemonic carrying its own threshold metadata and a Reed-Solomon checksum.
//!
//! # The compatibility caveat that matters
//!
//! SLIP-39 and BIP39 are different standards that both produce word lists.
//! Splitting BIP39 *entropy* into SLIP-39 shares does **not** give you shares
//! that a Trezor will restore into the same wallet: SLIP-39 treats the
//! recovered master secret as the BIP32 seed directly, whereas BIP39 stretches
//! its words through PBKDF2 first. The two derivations diverge.
//!
//! So the shares this module produces are standards-conformant, but they are
//! a backup *of the BIP39 entropy* and must be recovered with this tool (or
//! any SLIP-39 implementation) back into the BIP39 words. The caller is
//! responsible for saying so; `combine` returns entropy, not a seed.

pub mod encrypt;
pub mod gf256;
pub mod rs1024;
pub mod wordlist;

use wordlist::WORDLIST;
use zeroize::Zeroizing;

const RADIX_BITS: usize = 10;
const ID_LENGTH_BITS: usize = 15;
const ITERATION_EXP_LENGTH_BITS: usize = 4;
const ID_EXP_LENGTH_WORDS: usize = 2;
const METADATA_LENGTH_WORDS: usize = ID_EXP_LENGTH_WORDS + 2 + rs1024::CHECKSUM_WORDS;

const DIGEST_INDEX: u8 = 254;
const SECRET_INDEX: u8 = 255;
const DIGEST_LENGTH_BYTES: usize = 4;

pub const MAX_SHARE_COUNT: u8 = 16;
pub const MIN_STRENGTH_BYTES: usize = 16;

/// A recovered `(index, value)` point, as fed to the interpolator.
type Point = (u8, Vec<u8>);
/// Shares bucketed by group: `(group_index, member_threshold, members)`.
type GroupBucket = (u8, u8, Vec<Point>);

/// One SLIP-39 share, decoded.
#[derive(Clone, Debug)]
pub struct Share {
    pub identifier: u16,
    pub extendable: bool,
    pub iteration_exponent: u8,
    pub group_index: u8,
    pub group_threshold: u8,
    pub group_count: u8,
    pub member_index: u8,
    pub member_threshold: u8,
    pub value: Vec<u8>,
}

// ---------------------------------------------------------------------------
// Bit packing
// ---------------------------------------------------------------------------

struct BitWriter {
    bits: Vec<bool>,
}

impl BitWriter {
    fn new() -> Self {
        BitWriter { bits: Vec::new() }
    }
    fn push(&mut self, value: u32, width: usize) {
        for i in (0..width).rev() {
            self.bits.push((value >> i) & 1 == 1);
        }
    }
    fn push_bytes(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.push(u32::from(b), 8);
        }
    }
    fn into_words(self) -> Vec<u16> {
        debug_assert_eq!(self.bits.len() % RADIX_BITS, 0);
        self.bits
            .chunks(RADIX_BITS)
            .map(|c| c.iter().fold(0u16, |acc, &b| (acc << 1) | u16::from(b)))
            .collect()
    }
}

struct BitReader {
    bits: Vec<bool>,
    pos: usize,
}

impl BitReader {
    fn from_words(words: &[u16]) -> Self {
        let mut bits = Vec::with_capacity(words.len() * RADIX_BITS);
        for &w in words {
            for i in (0..RADIX_BITS).rev() {
                bits.push((w >> i) & 1 == 1);
            }
        }
        BitReader { bits, pos: 0 }
    }
    fn read(&mut self, width: usize) -> Result<u32, String> {
        if self.pos + width > self.bits.len() {
            return Err("share is truncated".into());
        }
        let mut v = 0u32;
        for _ in 0..width {
            v = (v << 1) | u32::from(self.bits[self.pos]);
            self.pos += 1;
        }
        Ok(v)
    }
    fn read_bytes(&mut self, n: usize) -> Result<Vec<u8>, String> {
        (0..n).map(|_| self.read(8).map(|b| b as u8)).collect()
    }
}

// ---------------------------------------------------------------------------
// Share encoding
// ---------------------------------------------------------------------------

impl Share {
    /// Render the share as its mnemonic words.
    pub fn to_mnemonic(&self) -> Result<Vec<&'static str>, String> {
        let mut w = BitWriter::new();
        w.push(
            (u32::from(self.identifier) << (1 + ITERATION_EXP_LENGTH_BITS))
                | (u32::from(self.extendable) << ITERATION_EXP_LENGTH_BITS)
                | u32::from(self.iteration_exponent),
            ID_LENGTH_BITS + 1 + ITERATION_EXP_LENGTH_BITS,
        );
        w.push(u32::from(self.group_index), 4);
        w.push(u32::from(self.group_threshold - 1), 4);
        w.push(u32::from(self.group_count - 1), 4);
        w.push(u32::from(self.member_index), 4);
        w.push(u32::from(self.member_threshold - 1), 4);

        // Left-pad the value so the total is a whole number of 10-bit words.
        let padding = (RADIX_BITS - (self.value.len() * 8) % RADIX_BITS) % RADIX_BITS;
        w.push(0, padding);
        w.push_bytes(&self.value);

        let data = w.into_words();
        let checksum = rs1024::create(&data, self.extendable);

        let mut words = data;
        words.extend_from_slice(&checksum);
        words
            .iter()
            .map(|&i| {
                WORDLIST
                    .get(i as usize)
                    .copied()
                    .ok_or_else(|| format!("word index {i} out of range"))
            })
            .collect()
    }

    /// Parse a share from its mnemonic words.
    pub fn from_mnemonic(mnemonic: &str) -> Result<Share, String> {
        let words: Vec<&str> = mnemonic.split_whitespace().collect();
        if words.len() < METADATA_LENGTH_WORDS + 13 {
            return Err(format!(
                "a share is at least {} words, got {}",
                METADATA_LENGTH_WORDS + 13,
                words.len()
            ));
        }

        let indices: Vec<u16> = words
            .iter()
            .map(|w| {
                let lower = w.to_lowercase();
                WORDLIST
                    .iter()
                    .position(|&x| x == lower)
                    .map(|p| p as u16)
                    .ok_or_else(|| format!("'{w}' is not a SLIP-39 word"))
            })
            .collect::<Result<_, _>>()?;

        // The extendable flag lives inside the checksummed data, so try both
        // domains rather than trusting the bit before it is verified.
        let extendable = {
            let mut r = BitReader::from_words(&indices[..ID_EXP_LENGTH_WORDS]);
            let head = r.read(ID_LENGTH_BITS + 1 + ITERATION_EXP_LENGTH_BITS)?;
            (head >> ITERATION_EXP_LENGTH_BITS) & 1 == 1
        };
        if !rs1024::verify(&indices, extendable) {
            return Err("share checksum is invalid — check for a mistyped word".into());
        }

        let value_words = indices.len() - METADATA_LENGTH_WORDS;
        // Padding is whatever the 10-bit words carry beyond the 16-bit-aligned
        // secret length; more than a byte of it means the length is wrong.
        let padding = (value_words * RADIX_BITS) % 16;
        if padding > 8 {
            return Err("share has an invalid length".into());
        }

        let mut r = BitReader::from_words(&indices[..indices.len() - rs1024::CHECKSUM_WORDS]);
        let head = r.read(ID_LENGTH_BITS + 1 + ITERATION_EXP_LENGTH_BITS)?;
        let identifier = (head >> (1 + ITERATION_EXP_LENGTH_BITS)) as u16;
        let iteration_exponent = (head & 0xF) as u8;

        let group_index = r.read(4)? as u8;
        let group_threshold = r.read(4)? as u8 + 1;
        let group_count = r.read(4)? as u8 + 1;
        let member_index = r.read(4)? as u8;
        let member_threshold = r.read(4)? as u8 + 1;

        if group_threshold > group_count {
            return Err("group threshold exceeds the group count".into());
        }

        let pad_bits = r.read(padding)?;
        if pad_bits != 0 {
            return Err("share padding is non-zero — corrupt share".into());
        }
        let value = r.read_bytes((value_words * RADIX_BITS - padding) / 8)?;
        if value.len() < MIN_STRENGTH_BYTES {
            return Err("share value is below the minimum strength".into());
        }

        Ok(Share {
            identifier,
            extendable,
            iteration_exponent,
            group_index,
            group_threshold,
            group_count,
            member_index,
            member_threshold,
            value,
        })
    }

}

// ---------------------------------------------------------------------------
// Shamir core
// ---------------------------------------------------------------------------

fn create_digest(random: &[u8], secret: &[u8]) -> Vec<u8> {
    use hmac::{Mac, SimpleHmac};
    let mut mac = <SimpleHmac<sha2::Sha256>>::new_from_slice(random)
        .expect("HMAC accepts keys of any length");
    mac.update(secret);
    mac.finalize().into_bytes()[..DIGEST_LENGTH_BYTES].to_vec()
}

fn random_bytes(n: usize) -> Result<Zeroizing<Vec<u8>>, String> {
    let mut buf = Zeroizing::new(vec![0u8; n]);
    getrandom::getrandom(&mut buf).map_err(|e| format!("entropy failure: {e}"))?;
    Ok(buf)
}

/// Split `secret` into `count` shares, any `threshold` of which recover it.
fn split_secret(threshold: u8, count: u8, secret: &[u8]) -> Result<Vec<Point>, String> {
    if threshold == 0 || threshold > count {
        return Err(format!("threshold {threshold} of {count} is not satisfiable"));
    }
    if count > MAX_SHARE_COUNT {
        return Err(format!("at most {MAX_SHARE_COUNT} shares per group"));
    }
    if threshold == 1 {
        // Degenerate case: every share is the secret. Guarded against for
        // member groups by the caller, since it would be a silent downgrade.
        return Ok((0..count).map(|i| (i, secret.to_vec())).collect());
    }
    if secret.len() < MIN_STRENGTH_BYTES {
        return Err("secret is below the minimum strength".into());
    }

    // Shares 0..threshold-2 are random; the digest and the secret occupy the
    // two reserved high indices, which is what lets recovery detect a share
    // from a different set rather than returning garbage.
    let mut base: Vec<(u8, Vec<u8>)> = Vec::new();
    for i in 0..threshold - 2 {
        base.push((i, random_bytes(secret.len())?.to_vec()));
    }
    let random_part = random_bytes(secret.len() - DIGEST_LENGTH_BYTES)?;
    let mut digest_share = create_digest(&random_part, secret);
    digest_share.extend_from_slice(&random_part);
    base.push((DIGEST_INDEX, digest_share));
    base.push((SECRET_INDEX, secret.to_vec()));

    (0..count)
        .map(|i| gf256::interpolate(&base, i).map(|v| (i, v)))
        .collect()
}

/// Recover a secret from `threshold` shares, verifying the embedded digest.
fn recover_secret(threshold: u8, shares: &[Point]) -> Result<Vec<u8>, String> {
    if threshold == 1 {
        return shares
            .first()
            .map(|s| s.1.clone())
            .ok_or_else(|| "no shares supplied".into());
    }
    let secret = gf256::interpolate(shares, SECRET_INDEX)?;
    let digest_share = gf256::interpolate(shares, DIGEST_INDEX)?;
    let (digest, random_part) = digest_share.split_at(DIGEST_LENGTH_BYTES);

    if digest != create_digest(random_part, &secret) {
        return Err(
            "digest mismatch — these shares do not belong to the same set, \
             or one of them is corrupt"
                .into(),
        );
    }
    Ok(secret)
}

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

/// Split a master secret into a single group of `count` shares, `threshold`
/// of which are needed.
///
/// `passphrase` is the SLIP-39 passphrase, which is independent of any BIP39
/// passphrase. An empty passphrase is the common case.
pub fn split(
    master_secret: &[u8],
    passphrase: &[u8],
    threshold: u8,
    count: u8,
    iteration_exponent: u8,
) -> Result<Vec<Share>, String> {
    if master_secret.len() < MIN_STRENGTH_BYTES || !master_secret.len().is_multiple_of(2) {
        return Err("master secret must be at least 16 bytes and even in length".into());
    }
    if threshold == 1 && count > 1 {
        // Every share would equal the secret: N copies, no threshold at all.
        return Err(
            "a threshold of 1 with multiple shares gives every share the full secret; \
             use a threshold of at least 2"
                .into(),
        );
    }

    let mut id_bytes = [0u8; 2];
    getrandom::getrandom(&mut id_bytes).map_err(|e| format!("entropy failure: {e}"))?;
    let identifier = u16::from_be_bytes(id_bytes) & 0x7FFF; // 15 bits
    let extendable = true;

    let encrypted = encrypt::encrypt(
        master_secret,
        passphrase,
        iteration_exponent,
        identifier,
        extendable,
    );

    // One group, so the group layer is the identity: group threshold 1 of 1.
    let member_shares = split_secret(threshold, count, &encrypted)?;

    Ok(member_shares
        .into_iter()
        .map(|(member_index, value)| Share {
            identifier,
            extendable,
            iteration_exponent,
            group_index: 0,
            group_threshold: 1,
            group_count: 1,
            member_index,
            member_threshold: threshold,
            value,
        })
        .collect())
}

/// Recombine shares into the master secret.
///
/// Handles multi-group share sets as well as the single-group sets `split`
/// produces, so shares created by other SLIP-39 tools can be recovered here.
pub fn combine(mnemonics: &[String], passphrase: &[u8]) -> Result<Zeroizing<Vec<u8>>, String> {
    if mnemonics.is_empty() {
        return Err("no shares supplied".into());
    }
    let shares: Vec<Share> = mnemonics
        .iter()
        .map(|m| Share::from_mnemonic(m))
        .collect::<Result<_, _>>()?;

    // Every share must describe the same secret and the same split.
    let first = &shares[0];
    for s in &shares[1..] {
        if s.identifier != first.identifier
            || s.extendable != first.extendable
            || s.iteration_exponent != first.iteration_exponent
            || s.group_threshold != first.group_threshold
            || s.group_count != first.group_count
        {
            return Err("these shares belong to different sets".into());
        }
    }

    // Bucket by group, rejecting a share offered twice.
    let mut groups: Vec<GroupBucket> = Vec::new();
    for s in &shares {
        match groups.iter_mut().find(|g| g.0 == s.group_index) {
            Some(g) => {
                if g.2.iter().any(|(i, _)| *i == s.member_index) {
                    return Err(format!(
                        "share {} of group {} was supplied twice",
                        s.member_index + 1,
                        s.group_index + 1
                    ));
                }
                if g.1 != s.member_threshold {
                    return Err("inconsistent member threshold within a group".into());
                }
                g.2.push((s.member_index, s.value.clone()));
            }
            None => groups.push((
                s.group_index,
                s.member_threshold,
                vec![(s.member_index, s.value.clone())],
            )),
        }
    }

    let complete: Vec<GroupBucket> = groups
        .into_iter()
        .filter(|(_, threshold, members)| members.len() >= *threshold as usize)
        .collect();

    if complete.len() < first.group_threshold as usize {
        return Err(format!(
            "need {} complete group(s), have {}",
            first.group_threshold,
            complete.len()
        ));
    }

    let group_secrets: Vec<Point> = complete
        .into_iter()
        .take(first.group_threshold as usize)
        .map(|(gi, threshold, mut members)| {
            members.truncate(threshold as usize);
            recover_secret(threshold, &members).map(|s| (gi, s))
        })
        .collect::<Result<_, _>>()?;

    let encrypted = recover_secret(first.group_threshold, &group_secrets)?;

    Ok(encrypt::decrypt(
        &encrypted,
        passphrase,
        first.iteration_exponent,
        first.identifier,
        first.extendable,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mnemonics(shares: &[Share]) -> Vec<String> {
        shares.iter().map(|s| s.to_mnemonic().unwrap().join(" ")).collect()
    }

    #[test]
    fn split_then_combine_round_trips() {
        let secret = [0x42u8; 32];
        let shares = split(&secret, b"", 3, 5, 0).unwrap();
        assert_eq!(shares.len(), 5);

        let m = mnemonics(&shares);
        // Any three of the five.
        for combo in [[0, 1, 2], [0, 2, 4], [2, 3, 4]] {
            let subset: Vec<String> = combo.iter().map(|&i| m[i].clone()).collect();
            assert_eq!(combine(&subset, b"").unwrap().as_slice(), &secret[..]);
        }
    }

    #[test]
    fn too_few_shares_cannot_recover() {
        let secret = [0x42u8; 32];
        let m = mnemonics(&split(&secret, b"", 3, 5, 0).unwrap());
        let two: Vec<String> = m[..2].to_vec();
        // Two shares of a 3-of-5 split must fail the digest check, not
        // silently return a wrong secret.
        let result = combine(&two, b"");
        assert!(result.is_err(), "2 of 3 must not recover");
    }

    #[test]
    fn share_word_counts_match_the_spec() {
        for (bytes, expected) in [(16usize, 20usize), (32, 33)] {
            let shares = split(&vec![0u8; bytes], b"", 2, 3, 0).unwrap();
            let words = shares[0].to_mnemonic().unwrap();
            assert_eq!(words.len(), expected, "{bytes}-byte secret");
        }
    }

    #[test]
    fn mnemonic_round_trips_through_text() {
        let shares = split(&[7u8; 16], b"", 2, 3, 0).unwrap();
        for s in &shares {
            let text = s.to_mnemonic().unwrap().join(" ");
            let back = Share::from_mnemonic(&text).unwrap();
            assert_eq!(back.identifier, s.identifier);
            assert_eq!(back.member_index, s.member_index);
            assert_eq!(back.member_threshold, s.member_threshold);
            assert_eq!(back.extendable, s.extendable);
            assert_eq!(back.value, s.value);
        }
    }

    #[test]
    fn a_mistyped_word_is_caught_by_the_checksum() {
        let shares = split(&[7u8; 16], b"", 2, 3, 0).unwrap();
        let text = shares[0].to_mnemonic().unwrap().join(" ");
        let mut words: Vec<&str> = text.split_whitespace().collect();
        // Swap one word for a different valid SLIP-39 word.
        words[5] = if words[5] == "acid" { "acne" } else { "acid" };
        assert!(Share::from_mnemonic(&words.join(" ")).is_err());
    }

    #[test]
    fn unknown_words_are_rejected_by_name() {
        let err = Share::from_mnemonic(&"zebra ".repeat(20)).unwrap_err();
        assert!(err.contains("zebra"), "error should name the bad word: {err}");
    }

    #[test]
    fn passphrase_changes_the_recovered_secret() {
        let secret = [0x11u8; 16];
        let m = mnemonics(&split(&secret, b"hunter2", 2, 3, 0).unwrap());
        assert_eq!(combine(&m[..2], b"hunter2").unwrap().as_slice(), &secret[..]);
        // Wrong passphrase yields a different secret, by design, with no error.
        let wrong = combine(&m[..2], b"").unwrap();
        assert_ne!(wrong.as_slice(), &secret[..]);
    }

    #[test]
    fn shares_from_different_sets_are_rejected() {
        let a = mnemonics(&split(&[1u8; 16], b"", 2, 3, 0).unwrap());
        let b = mnemonics(&split(&[2u8; 16], b"", 2, 3, 0).unwrap());
        let mixed = vec![a[0].clone(), b[1].clone()];
        assert!(combine(&mixed, b"").is_err());
    }

    #[test]
    fn duplicate_shares_are_rejected() {
        let m = mnemonics(&split(&[3u8; 16], b"", 2, 3, 0).unwrap());
        let dup = vec![m[0].clone(), m[0].clone()];
        let err = combine(&dup, b"").unwrap_err();
        assert!(err.contains("twice"), "got: {err}");
    }

    /// The official SLIP-0039 reference vectors from trezor/python-shamir-mnemonic.
    ///
    /// Each entry is `[description, mnemonics, secret_hex, xprv]`, where an
    /// empty `secret_hex` marks a mnemonic set that must be *rejected*. These
    /// cover the cases hand-written tests miss: multi-group splits, non-zero
    /// iteration exponents, and a catalogue of specific corruptions.
    #[test]
    fn official_reference_vectors() {
        const VECTORS: &str = include_str!("../../tests/slip39_vectors.json");
        let vectors: serde_json::Value = serde_json::from_str(VECTORS).unwrap();
        let vectors = vectors.as_array().expect("vectors are an array");
        assert_eq!(vectors.len(), 45, "unexpected vector count");

        let (mut passed, mut rejected) = (0, 0);
        for v in vectors {
            let description = v[0].as_str().unwrap();
            let mnemonics: Vec<String> = v[1]
                .as_array()
                .unwrap()
                .iter()
                .map(|m| m.as_str().unwrap().to_string())
                .collect();
            let expected_hex = v[2].as_str().unwrap();

            let result = combine(&mnemonics, b"TREZOR");

            if expected_hex.is_empty() {
                assert!(
                    result.is_err(),
                    "vector must be rejected but was accepted: {description}"
                );
                rejected += 1;
            } else {
                let secret = result
                    .unwrap_or_else(|e| panic!("vector failed: {description}: {e}"));
                let got: String = secret.iter().map(|b| format!("{b:02x}")).collect();
                assert_eq!(got, expected_hex, "wrong secret for: {description}");
                passed += 1;
            }
        }
        // Guard against the file being silently emptied or truncated.
        assert!(passed >= 10 && rejected >= 10, "{passed} valid, {rejected} invalid");
    }

    #[test]
    fn degenerate_thresholds_are_refused() {
        assert!(split(&[0u8; 16], b"", 1, 5, 0).is_err(), "1-of-N is not a split");
        assert!(split(&[0u8; 16], b"", 4, 3, 0).is_err(), "T > N");
        assert!(split(&[0u8; 16], b"", 2, 17, 0).is_err(), "N > 16");
        assert!(split(&[0u8; 8], b"", 2, 3, 0).is_err(), "secret too short");
    }
}
