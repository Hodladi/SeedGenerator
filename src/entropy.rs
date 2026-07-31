//! Entropy sources.
//!
//! Three modes, in increasing order of paranoia:
//!
//! * `Os`   — the operating system CSPRNG (`getrandom`).
//! * `Dice` — physical d6 rolls, hashed with SHA-256 (the Coldcard method).
//! * `Both` — the two XOR:ed together, so the result stays unpredictable
//!   even if *one* of the sources is backdoored.
//!
//! Every buffer that touches entropy is `Zeroizing`, so it is overwritten with
//! zeroes when dropped rather than merely freed.

use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

/// How many bytes of entropy a given mnemonic length needs.
/// BIP39: 128 bits -> 12 words, 256 bits -> 24 words.
pub const fn bytes_for_words(words: usize) -> usize {
    match words {
        12 => 16,
        24 => 32,
        // Unreachable: the CLI validates words to 12|24 before this. Fail
        // toward MORE entropy, never less, if a future caller slips through.
        _ => 32,
    }
}

/// Minimum number of d6 rolls to reach the requested entropy.
///
/// Each roll carries log2(6) ≈ 2.585 bits. 50 rolls exceed 128 bits. 99
/// rolls are 255.91 bits — fractionally *under* 256, accepted deliberately
/// because 99 is Coldcard's documented convention and the 0.09-bit shortfall
/// is meaningless; the honest framing matters more than the rounding. The
/// SHA-256 step below is an extractor, not a source, so these counts carry
/// the whole burden.
pub const fn dice_rolls_for_bytes(bytes: usize) -> usize {
    match bytes {
        16 => 50, // 129.2 bits
        32 => 99, // 255.9 bits — the Coldcard convention
        // Unreachable from the CLI (12/24 words only); over-collect rather
        // than under-collect if a future caller passes something new.
        _ => 99,
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Source {
    Os,
    Dice,
    Both,
}

/// Draw `n` bytes from the OS CSPRNG.
///
/// `getrandom` maps to `getentropy`/`arc4random_buf` on macOS+BSD,
/// `getrandom(2)` on Linux and `BCryptGenRandom` on Windows. There is no
/// userspace PRNG state that could be seeded predictably or leaked.
pub fn from_os(n: usize) -> Result<Zeroizing<Vec<u8>>, String> {
    let mut buf = Zeroizing::new(vec![0u8; n]);
    getrandom::getrandom(buf.as_mut_slice())
        .map_err(|e| format!("OS entropy source failed: {e}"))?;
    Ok(buf)
}

/// Extract `n` bytes of entropy from a sequence of d6 rolls.
///
/// The rolls are hashed as their ASCII digits ('1'..='6'), matching
/// Coldcard's documented dice method, so the same rolls reproduce the same
/// seed there — that is what makes the result verifiable against a second
/// tool. Note that Ian Coleman's web tool is NOT equivalent in its dice
/// mode: it remaps every rolled 6 to 0 before hashing, so it yields
/// different words for the same physical rolls. To cross-check there, enter
/// the rolls in its "Base 10" mode instead.
///
/// SHA-256 here is an *extractor*, not a source: it spreads the rolls'
/// entropy evenly across the output. It cannot add entropy that the rolls
/// did not contain, which is why `dice_rolls_for_bytes` must be respected.
pub fn from_dice(rolls: &[u8], n: usize) -> Result<Zeroizing<Vec<u8>>, String> {
    if rolls.iter().any(|d| !(1..=6).contains(d)) {
        return Err("dice values must be 1-6".into());
    }
    let required = dice_rolls_for_bytes(n);
    if rolls.len() < required {
        return Err(format!(
            "need at least {required} rolls for {}-bit entropy, got {}",
            n * 8,
            rolls.len()
        ));
    }

    // ASCII digits, so `4 2 6` hashes as b"426" — same preimage other tools use.
    let ascii: Zeroizing<Vec<u8>> = Zeroizing::new(rolls.iter().map(|d| b'0' + d).collect());

    let digest = Zeroizing::new(Sha256::digest(ascii.as_slice()).to_vec());
    if n > digest.len() {
        return Err("cannot extract more than 32 bytes from one hash".into());
    }
    Ok(Zeroizing::new(digest[..n].to_vec()))
}

/// XOR two entropy buffers.
///
/// XOR is the right combiner here: the output is unpredictable as long as
/// *at least one* input is. A compromised RNG cannot steer the result, and
/// biased dice cannot either.
pub fn mix(a: &[u8], b: &[u8]) -> Result<Zeroizing<Vec<u8>>, String> {
    if a.len() != b.len() {
        return Err("entropy buffers differ in length".into());
    }
    Ok(Zeroizing::new(
        a.iter().zip(b.iter()).map(|(x, y)| x ^ y).collect(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn os_entropy_has_requested_length() {
        assert_eq!(from_os(32).unwrap().len(), 32);
        assert_eq!(from_os(16).unwrap().len(), 16);
    }

    #[test]
    fn dice_extraction_is_deterministic() {
        let rolls = vec![1u8; 99];
        let a = from_dice(&rolls, 32).unwrap();
        let b = from_dice(&rolls, 32).unwrap();
        assert_eq!(a.as_slice(), b.as_slice());
    }

    #[test]
    fn dice_hashes_ascii_digits() {
        // Known-answer test: 99 rolls of "1" is SHA256("111...1" x99).
        let rolls = vec![1u8; 99];
        let got = from_dice(&rolls, 32).unwrap();
        let want = Sha256::digest("1".repeat(99).as_bytes());
        assert_eq!(got.as_slice(), want.as_slice());
    }

    #[test]
    fn dice_rejects_too_few_rolls() {
        assert!(from_dice(&[1u8; 98], 32).is_err());
        assert!(from_dice(&[1u8; 49], 16).is_err());
    }

    #[test]
    fn dice_rejects_out_of_range_values() {
        let mut rolls = vec![1u8; 99];
        rolls[7] = 7;
        assert!(from_dice(&rolls, 32).is_err());
        rolls[7] = 0;
        assert!(from_dice(&rolls, 32).is_err());
    }

    #[test]
    fn mix_is_xor_and_length_checked() {
        let a = [0xffu8, 0x00, 0xaa];
        let b = [0x0fu8, 0xf0, 0xaa];
        assert_eq!(mix(&a, &b).unwrap().as_slice(), &[0xf0, 0xf0, 0x00]);
        assert!(mix(&a, &b[..2]).is_err());
    }

    #[test]
    fn mixing_with_either_side_unknown_changes_output() {
        let dice = from_dice(&[3u8; 99], 32).unwrap();
        let os = from_os(32).unwrap();
        let mixed = mix(&os, &dice).unwrap();
        assert_ne!(mixed.as_slice(), dice.as_slice());
        assert_ne!(mixed.as_slice(), os.as_slice());
    }
}
