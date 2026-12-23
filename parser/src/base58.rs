use crate::Pubkey;

const ALPHABET: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
/// Longest base58 encoding of 32 bytes.
const MAX_LEN: usize = 44;

/// Base58 text of an address, as wallets and explorers show it.
#[derive(Clone, Copy)]
pub struct Base58Pubkey {
    buf: [u8; MAX_LEN],
    len: usize,
}

impl Base58Pubkey {
    pub fn as_str(&self) -> &str {
        // Only alphabet characters are written, so the text is ASCII.
        core::str::from_utf8(&self.buf[MAX_LEN - self.len..]).unwrap_or("")
    }
}

/// Encodes `key` in base58 with Bitcoin's alphabet, the encoding of Solana addresses.
pub fn encode_pubkey(key: &Pubkey) -> Base58Pubkey {
    // Base-58 digits, least significant first.
    let mut digits = [0u8; MAX_LEN];
    let mut num_digits = 0usize;
    for &byte in key {
        let mut carry = u32::from(byte);
        for digit in digits.iter_mut().take(num_digits) {
            carry += u32::from(*digit) << 8;
            *digit = (carry % 58) as u8;
            carry /= 58;
        }
        while carry > 0 {
            digits[num_digits] = (carry % 58) as u8;
            num_digits += 1;
            carry /= 58;
        }
    }
    let leading_zeros = key.iter().take_while(|&&b| b == 0).count();

    let mut out = Base58Pubkey {
        buf: [0; MAX_LEN],
        len: num_digits + leading_zeros,
    };
    // Written right-aligned, most significant digit first.
    let mut pos = MAX_LEN;
    for &digit in digits.iter().take(num_digits) {
        pos -= 1;
        out.buf[pos] = ALPHABET[usize::from(digit)];
    }
    for _ in 0..leading_zeros {
        pos -= 1;
        out.buf[pos] = ALPHABET[0];
    }
    out
}
