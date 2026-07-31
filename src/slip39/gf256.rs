//! Arithmetic in GF(256), and Lagrange interpolation over it.
//!
//! SLIP-0039 performs Shamir secret sharing byte-wise in GF(256) with the
//! reducing polynomial x^8 + x^4 + x^3 + x + 1 (0x11B) and generator x + 1.
//! Every byte position of the secret is an independent polynomial, which is
//! why splitting is length-preserving.

/// Exponent and logarithm tables for the multiplicative group.
///
/// Built at compile time so there is no lazy initialisation and no
/// opportunity for the tables to be observed mid-construction.
const fn build_tables() -> ([u8; 255], [u8; 256]) {
    let mut exp = [0u8; 255];
    let mut log = [0u8; 256];
    let mut poly: u16 = 1;
    let mut i = 0;
    while i < 255 {
        exp[i] = poly as u8;
        log[poly as usize] = i as u8;
        // Multiply by the generator (x + 1), then reduce.
        poly = (poly << 1) ^ poly;
        if poly & 0x100 != 0 {
            poly ^= 0x11B;
        }
        i += 1;
    }
    (exp, log)
}

const TABLES: ([u8; 255], [u8; 256]) = build_tables();
const EXP: [u8; 255] = TABLES.0;
const LOG: [u8; 256] = TABLES.1;

use zeroize::Zeroizing;

/// Evaluate the interpolated polynomial through `shares` at abscissa `x`.
///
/// `shares` is a slice of `(x, y_bytes)` points. All `y` values must be the
/// same length; the result has that same length.
///
/// This is the operation that both splits and recovers: splitting evaluates
/// at each share index, recovery evaluates at index 255 (the secret) and 254
/// (the digest). Everything flowing through here is secret material, so the
/// result is born zeroized and allocated exactly once.
pub fn interpolate<V: AsRef<[u8]>>(
    shares: &[(u8, V)],
    x: u8,
) -> Result<Zeroizing<Vec<u8>>, String> {
    if shares.is_empty() {
        return Err("no shares to interpolate".into());
    }
    let len = shares[0].1.as_ref().len();
    if shares.iter().any(|s| s.1.as_ref().len() != len) {
        return Err("share values differ in length".into());
    }
    // Duplicate abscissas would make the Lagrange basis divide by zero.
    for (i, a) in shares.iter().enumerate() {
        if shares.iter().skip(i + 1).any(|b| b.0 == a.0) {
            return Err(format!("duplicate share index {}", a.0));
        }
    }

    // If x is already one of the sample points, the answer is that sample.
    if let Some(s) = shares.iter().find(|s| s.0 == x) {
        return Ok(Zeroizing::new(s.1.as_ref().to_vec()));
    }

    let log_prod: i32 = shares
        .iter()
        .map(|s| LOG[(s.0 ^ x) as usize] as i32)
        .sum();

    let mut result = Zeroizing::new(vec![0u8; len]);
    for share in shares {
        // Lagrange basis polynomial for this share, in log form.
        let denom: i32 = shares
            .iter()
            .map(|other| LOG[(share.0 ^ other.0) as usize] as i32)
            .sum();
        let log_basis =
            (log_prod - LOG[(share.0 ^ x) as usize] as i32 - denom).rem_euclid(255);

        for (out, &val) in result.iter_mut().zip(share.1.as_ref().iter()) {
            // log is undefined at zero; zero contributes nothing.
            if val != 0 {
                let idx = ((LOG[val as usize] as i32 + log_basis) % 255) as usize;
                *out ^= EXP[idx];
            }
        }
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tables_are_inverse_of_each_other() {
        for i in 0..255usize {
            assert_eq!(LOG[EXP[i] as usize] as usize, i);
        }
        // Every non-zero element appears exactly once in the exp table.
        let mut seen = [false; 256];
        for &e in EXP.iter() {
            assert!(!seen[e as usize], "exp table repeats {e}");
            seen[e as usize] = true;
        }
        assert!(!seen[0], "zero is not in the multiplicative group");
    }

    #[test]
    fn interpolating_at_a_sample_point_returns_that_sample() {
        let shares = vec![(0u8, vec![1, 2, 3]), (1u8, vec![4, 5, 6])];
        assert_eq!(interpolate(&shares, 0).unwrap().as_slice(), &[1, 2, 3]);
        assert_eq!(interpolate(&shares, 1).unwrap().as_slice(), &[4, 5, 6]);
    }

    #[test]
    fn two_points_determine_a_line_recoverably() {
        // A degree-1 polynomial through two points: any two of the three
        // evaluations must reconstruct the same value at x = 255.
        let base = vec![(0u8, vec![0xAA, 0xBB]), (1u8, vec![0x11, 0x22])];
        let secret = interpolate(&base, 255).unwrap();

        let p2 = interpolate(&base, 2).unwrap().to_vec();
        let from_other_pair = interpolate(&[(1u8, vec![0x11, 0x22]), (2u8, p2)], 255).unwrap();
        assert_eq!(secret, from_other_pair);
    }

    #[test]
    fn rejects_duplicate_indices_and_ragged_lengths() {
        let dup = vec![(1u8, vec![1]), (1u8, vec![2])];
        assert!(interpolate(&dup, 0).is_err());

        let ragged = vec![(0u8, vec![1, 2]), (1u8, vec![3])];
        assert!(interpolate(&ragged, 0).is_err());

        assert!(interpolate::<Vec<u8>>(&[], 0).is_err());
    }
}
