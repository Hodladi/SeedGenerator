//! BIP39 mnemonic handling.
//!
//! The mnemonic and the 64-byte seed it stretches to are the only true secrets
//! in this program. Both live in `Zeroizing` containers and are destroyed on
//! drop; neither is ever formatted into a `String` that outlives the screen.

use bip39::{Language, Mnemonic};
use zeroize::{Zeroize, Zeroizing};

/// The 2048-word BIP39 English wordlist.
///
/// Exposed so input handling can validate each word as it is typed, rather
/// than accepting 24 words and failing on the checksum at the end with no
/// clue which one was wrong.
pub fn wordlist() -> &'static [&'static str; 2048] {
    Language::English.word_list()
}

/// Word counts BIP39 permits, longest first — 24 is the common choice.
pub const VALID_WORD_COUNTS: [usize; 5] = [24, 12, 15, 18, 21];

/// A generated mnemonic together with the seed derived from it.
pub struct Secret {
    mnemonic: Mnemonic,
    seed: Zeroizing<Vec<u8>>,
    passphrase_used: bool,
}

impl Secret {
    /// Build a mnemonic from raw entropy and stretch it to a BIP32 seed.
    ///
    /// The optional passphrase is BIP39's "25th word": it produces a
    /// completely different wallet from the same words. Losing it loses the
    /// funds — the caller is responsible for saying so.
    pub fn from_entropy(entropy: &[u8], passphrase: &str) -> Result<Self, String> {
        if !matches!(entropy.len(), 16 | 20 | 24 | 28 | 32) {
            return Err(format!(
                "entropy must be 16-32 bytes in 4-byte steps, got {}",
                entropy.len()
            ));
        }
        let mnemonic = Mnemonic::from_entropy_in(Language::English, entropy)
            .map_err(|e| format!("mnemonic encoding failed: {e}"))?;
        // `to_seed` returns a stack array; copy it into the zeroized heap
        // buffer, then wipe the stack original rather than merely drop it.
        let mut raw = mnemonic.to_seed(passphrase);
        let seed = Zeroizing::new(raw.to_vec());
        raw.zeroize();

        Ok(Secret {
            mnemonic,
            seed,
            passphrase_used: !passphrase.is_empty(),
        })
    }

    /// Recover a `Secret` from words the user already holds.
    ///
    /// This is what makes the tool usable as a *verifier*: type an existing
    /// seed back in and confirm it produces the xpub your wallet shows.
    pub fn from_words(words: &str, passphrase: &str) -> Result<Self, String> {
        // Normalise what a human types: the BIP39 wordlist is lowercase, and
        // extra or ragged whitespace is a transcription artefact, not part of
        // the secret. The checksum still has to hold afterwards.
        let mut normalized: Zeroizing<String> = Zeroizing::new(String::with_capacity(words.len()));
        for w in words.split_whitespace() {
            if !normalized.is_empty() {
                normalized.push(' ');
            }
            // Char-by-char, so no per-word String is allocated and freed
            // unwiped. The wordlist is ASCII; anything else will simply fail
            // the parse below.
            for c in w.chars() {
                normalized.extend(c.to_lowercase());
            }
        }
        let mnemonic = Mnemonic::parse_in_normalized(Language::English, &normalized)
            .map_err(|e| format!("invalid mnemonic: {e}"))?;
        let mut raw = mnemonic.to_seed(passphrase);
        let seed = Zeroizing::new(raw.to_vec());
        raw.zeroize();
        Ok(Secret {
            mnemonic,
            seed,
            passphrase_used: !passphrase.is_empty(),
        })
    }

    pub fn words(&self) -> Vec<&'static str> {
        self.mnemonic.words().collect()
    }

    pub fn word_count(&self) -> usize {
        self.mnemonic.word_count()
    }

    pub fn seed_bytes(&self) -> &[u8] {
        &self.seed
    }

    /// The raw entropy behind the words — 16 bytes for a 12-word mnemonic,
    /// 32 for 24 words.
    ///
    /// This is what Shamir splits. Splitting the *entropy* rather than the
    /// stretched seed is what lets the shares reconstruct the original BIP39
    /// words, so a recovered backup can be typed into any wallet. Splitting
    /// the 64-byte seed would recover something no wallet accepts as input.
    pub fn entropy(&self) -> Zeroizing<Vec<u8>> {
        let (mut bytes, len) = self.mnemonic.to_entropy_array();
        let out = Zeroizing::new(bytes[..len].to_vec());
        bytes.zeroize();
        out
    }

    pub fn passphrase_used(&self) -> bool {
        self.passphrase_used
    }
}

impl Drop for Secret {
    fn drop(&mut self) {
        // `seed` zeroizes itself. The bip39 crate's own zeroize support
        // handles the mnemonic's word storage; this impl exists so the
        // ordering is explicit and a future refactor cannot quietly drop it.
        use zeroize::Zeroize;
        self.seed.zeroize();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The canonical BIP39 English test vector.
    const ALL_ZERO_12: &str =
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

    #[test]
    fn known_entropy_produces_known_words() {
        let s = Secret::from_entropy(&[0u8; 16], "").unwrap();
        assert_eq!(s.words().join(" "), ALL_ZERO_12);
        assert_eq!(s.word_count(), 12);
    }

    #[test]
    fn known_vector_seed_matches_bip39() {
        // BIP39 vector: all-zero entropy, passphrase "TREZOR".
        let s = Secret::from_entropy(&[0u8; 16], "TREZOR").unwrap();
        let expected = "c55257c360c07c72029aebc1b53c05ed0362ada38ead3e3e9efa3708e5349553\
                        1f09a6987599d18264c1e1c92f2cf141630c7a3c4ab7c81b2f001698e7463b04";
        assert_eq!(hex(s.seed_bytes()), expected);
    }

    #[test]
    fn twentyfour_words_need_32_bytes() {
        let s = Secret::from_entropy(&[0u8; 32], "").unwrap();
        assert_eq!(s.word_count(), 24);
        assert_eq!(s.seed_bytes().len(), 64);
    }

    #[test]
    fn invalid_entropy_lengths_are_rejected() {
        assert!(Secret::from_entropy(&[0u8; 15], "").is_err());
        assert!(Secret::from_entropy(&[0u8; 33], "").is_err());
        assert!(Secret::from_entropy(&[], "").is_err());
    }

    #[test]
    fn passphrase_changes_the_seed_entirely() {
        let a = Secret::from_entropy(&[7u8; 32], "").unwrap();
        let b = Secret::from_entropy(&[7u8; 32], "correct horse").unwrap();
        assert_eq!(a.words(), b.words(), "same words");
        assert_ne!(a.seed_bytes(), b.seed_bytes(), "different wallet");
        assert!(!a.passphrase_used());
        assert!(b.passphrase_used());
    }

    #[test]
    fn round_trips_through_words() {
        let a = Secret::from_entropy(&[42u8; 32], "").unwrap();
        let b = Secret::from_words(&a.words().join(" "), "").unwrap();
        assert_eq!(a.seed_bytes(), b.seed_bytes());
    }

    #[test]
    fn checksum_errors_are_caught_on_import() {
        // Valid words, wrong BIP39 checksum: last word swapped.
        let bad = ALL_ZERO_12.replace("about", "abandon");
        assert!(Secret::from_words(&bad, "").is_err());
        // Word that is not in the wordlist at all.
        assert!(Secret::from_words("zzzz not real words", "").is_err());
    }

    #[test]
    fn import_tolerates_whitespace_and_case() {
        let messy = format!("  {}  ", ALL_ZERO_12.to_uppercase().replace(' ', "   "));
        let s = Secret::from_words(messy.trim(), "").unwrap();
        assert_eq!(s.words().join(" "), ALL_ZERO_12);
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }
}
