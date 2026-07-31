//! The RS1024 checksum from SLIP-0039.
//!
//! A Reed-Solomon code over GF(1024) occupying the final three words of every
//! share. It detects any three wrong words and, unlike a plain hash, is
//! specified so that a share with a typo fails loudly rather than silently
//! recovering the wrong secret.

const GEN: [u32; 10] = [
    0x00E0_E040,
    0x01C1_C080,
    0x0383_8100,
    0x0707_0200,
    0x0E0E_0009,
    0x1C0C_2412,
    0x3808_6C24,
    0x3090_FC48,
    0x21B1_F890,
    0x03F3_F120,
];

/// Customization string for a standard share set.
pub const CUSTOMIZATION: &[u8] = b"shamir";
/// Customization string used when the extendable-backup flag is set.
pub const CUSTOMIZATION_EXTENDABLE: &[u8] = b"shamir_extendable";

pub const CHECKSUM_WORDS: usize = 3;

fn polymod(values: &[u16]) -> u32 {
    let mut chk: u32 = 1;
    for &v in values {
        let b = chk >> 20;
        chk = ((chk & 0xF_FFFF) << 10) ^ u32::from(v);
        for (i, g) in GEN.iter().enumerate() {
            if (b >> i) & 1 != 0 {
                chk ^= g;
            }
        }
    }
    chk
}

fn customization(extendable: bool) -> &'static [u8] {
    if extendable {
        CUSTOMIZATION_EXTENDABLE
    } else {
        CUSTOMIZATION
    }
}

/// Compute the three checksum words for `data`.
pub fn create(data: &[u16], extendable: bool) -> [u16; CHECKSUM_WORDS] {
    // `values` carries the share's secret words while the checksum runs.
    let mut values: zeroize::Zeroizing<Vec<u16>> = zeroize::Zeroizing::new(
        customization(extendable)
            .iter()
            .map(|&b| u16::from(b))
            .collect(),
    );
    values.reserve(data.len() + CHECKSUM_WORDS);
    values.extend_from_slice(data);
    values.extend_from_slice(&[0; CHECKSUM_WORDS]);

    let poly = polymod(&values) ^ 1;
    let mut out = [0u16; CHECKSUM_WORDS];
    for (i, slot) in out.iter_mut().enumerate() {
        *slot = ((poly >> (10 * (CHECKSUM_WORDS - 1 - i))) & 0x3FF) as u16;
    }
    out
}

/// Verify a full share (data words followed by the three checksum words).
pub fn verify(share: &[u16], extendable: bool) -> bool {
    let mut values: zeroize::Zeroizing<Vec<u16>> = zeroize::Zeroizing::new(
        customization(extendable)
            .iter()
            .map(|&b| u16::from(b))
            .collect(),
    );
    values.reserve(share.len());
    values.extend_from_slice(share);
    polymod(&values) == 1
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn created_checksum_verifies() {
        let data: Vec<u16> = (0..17u16).map(|i| i * 37 % 1024).collect();
        for extendable in [false, true] {
            let cs = create(&data, extendable);
            let mut full = data.clone();
            full.extend_from_slice(&cs);
            assert!(verify(&full, extendable));
        }
    }

    #[test]
    fn a_single_wrong_word_is_rejected() {
        let data: Vec<u16> = (0..17u16).map(|i| i * 37 % 1024).collect();
        let cs = create(&data, false);
        let mut full = data.clone();
        full.extend_from_slice(&cs);

        for pos in 0..full.len() {
            let mut broken = full.clone();
            broken[pos] ^= 1;
            assert!(!verify(&broken, false), "typo at {pos} went undetected");
        }
    }

    #[test]
    fn transposed_words_are_rejected() {
        let data: Vec<u16> = (0..17u16).map(|i| i * 37 % 1024).collect();
        let cs = create(&data, false);
        let mut full = data.clone();
        full.extend_from_slice(&cs);

        let mut swapped = full.clone();
        swapped.swap(3, 4);
        assert!(!verify(&swapped, false), "transposition went undetected");
    }

    #[test]
    fn customization_strings_do_not_cross_validate() {
        let data: Vec<u16> = (0..17u16).map(|i| i * 11 % 1024).collect();
        let cs = create(&data, false);
        let mut full = data.clone();
        full.extend_from_slice(&cs);
        assert!(verify(&full, false));
        assert!(
            !verify(&full, true),
            "extendable flag must change the checksum domain"
        );
    }
}
