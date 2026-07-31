//! The SLIP-0039 master-secret encryption layer.
//!
//! Before it is split, the master secret is put through a four-round Feistel
//! network whose round function is PBKDF2-HMAC-SHA256. This is what makes a
//! SLIP-39 passphrase work without a separate "wrong passphrase" signal:
//! every passphrase decrypts to *some* valid-looking secret, so an attacker
//! who obtains enough shares still cannot tell whether they guessed right.
//!
//! That property is also the trap: there is no way for software to tell you
//! the passphrase was mistyped. It simply yields a different wallet.

use sha2::Sha256;
use zeroize::Zeroizing;

const BASE_ITERATION_COUNT: u32 = 10_000;
const ROUND_COUNT: u8 = 4;

/// Salt for the round function. The extendable-backup flag removes the
/// identifier from the salt, which is what lets a later share set for the
/// same secret interoperate with an earlier one.
fn salt(identifier: u16, extendable: bool) -> Vec<u8> {
    if extendable {
        Vec::new()
    } else {
        let mut s = b"shamir".to_vec();
        s.extend_from_slice(&identifier.to_be_bytes());
        s
    }
}

fn round_function(
    i: u8,
    passphrase: &[u8],
    exponent: u8,
    salt: &[u8],
    r: &[u8],
) -> Zeroizing<Vec<u8>> {
    let mut password = Zeroizing::new(Vec::with_capacity(1 + passphrase.len()));
    password.push(i);
    password.extend_from_slice(passphrase);

    // The salt embeds R — half the secret — so it is zeroized like the rest.
    let mut full_salt = Zeroizing::new(Vec::with_capacity(salt.len() + r.len()));
    full_salt.extend_from_slice(salt);
    full_salt.extend_from_slice(r);

    let iterations = (BASE_ITERATION_COUNT << exponent) / u32::from(ROUND_COUNT);
    let mut out = Zeroizing::new(vec![0u8; r.len()]);
    pbkdf2::pbkdf2_hmac::<Sha256>(&password, &full_salt, iterations, &mut out);
    out
}

fn feistel(
    secret: &[u8],
    passphrase: &[u8],
    exponent: u8,
    identifier: u16,
    extendable: bool,
    reverse: bool,
) -> Zeroizing<Vec<u8>> {
    let half = secret.len() / 2;
    let mut l = Zeroizing::new(secret[..half].to_vec());
    let mut r = Zeroizing::new(secret[half..].to_vec());
    let salt = salt(identifier, extendable);

    for round in 0..ROUND_COUNT {
        let i = if reverse { ROUND_COUNT - 1 - round } else { round };
        let f = round_function(i, passphrase, exponent, &salt, &r);
        let next_r: Vec<u8> = l.iter().zip(f.iter()).map(|(a, b)| a ^ b).collect();
        l = r;
        r = Zeroizing::new(next_r);
    }

    let mut out = Zeroizing::new(Vec::with_capacity(secret.len()));
    out.extend_from_slice(&r);
    out.extend_from_slice(&l);
    out
}

pub fn encrypt(
    master_secret: &[u8],
    passphrase: &[u8],
    exponent: u8,
    identifier: u16,
    extendable: bool,
) -> Zeroizing<Vec<u8>> {
    feistel(master_secret, passphrase, exponent, identifier, extendable, false)
}

pub fn decrypt(
    encrypted: &[u8],
    passphrase: &[u8],
    exponent: u8,
    identifier: u16,
    extendable: bool,
) -> Zeroizing<Vec<u8>> {
    feistel(encrypted, passphrase, exponent, identifier, extendable, true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encrypt_then_decrypt_round_trips() {
        let secret = [0x0Cu8; 16];
        for &extendable in &[false, true] {
            let enc = encrypt(&secret, b"TREZOR", 0, 0x1234, extendable);
            assert_ne!(enc.as_slice(), &secret[..], "must not be a no-op");
            let dec = decrypt(&enc, b"TREZOR", 0, 0x1234, extendable);
            assert_eq!(dec.as_slice(), &secret[..]);
        }
    }

    #[test]
    fn every_input_changes_the_ciphertext() {
        let secret = [0x0Cu8; 16];
        let base = encrypt(&secret, b"", 0, 1, false);
        assert_ne!(base, encrypt(&secret, b"x", 0, 1, false), "passphrase");
        assert_ne!(base, encrypt(&secret, b"", 1, 1, false), "exponent");
        assert_ne!(base, encrypt(&secret, b"", 0, 2, false), "identifier");
        assert_ne!(base, encrypt(&secret, b"", 0, 1, true), "extendable flag");
    }

    #[test]
    fn a_wrong_passphrase_yields_a_different_secret_without_error() {
        // This is the designed behaviour, and the reason the CLI must warn
        // rather than promise to detect a mistyped passphrase.
        let secret = [0xABu8; 32];
        let enc = encrypt(&secret, b"correct", 0, 7, false);
        let wrong = decrypt(&enc, b"wrong", 0, 7, false);
        assert_eq!(wrong.len(), secret.len());
        assert_ne!(wrong.as_slice(), &secret[..]);
    }

    #[test]
    fn length_is_preserved_for_all_valid_strengths() {
        for len in [16usize, 20, 24, 28, 32] {
            let secret = vec![0x5A; len];
            assert_eq!(encrypt(&secret, b"", 0, 1, false).len(), len);
        }
    }
}
