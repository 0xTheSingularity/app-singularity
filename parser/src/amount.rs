/// Largest number of decimals [`format_amount`] accepts. Token mints store decimals in a `u8`,
/// but no real mint goes beyond this, and a bound keeps the output buffer small.
pub const MAX_DECIMALS: u8 = 24;
/// `u64::MAX` has 20 digits; below one unit the text is `0.` followed by every decimal.
const MAX_LEN: usize = 2 + MAX_DECIMALS as usize + 20;

/// Decimal text of an amount.
#[derive(Clone, Copy)]
pub struct AmountString {
    buf: [u8; MAX_LEN],
    len: usize,
}

impl AmountString {
    pub fn as_str(&self) -> &str {
        // Only ASCII digits and '.' are written.
        core::str::from_utf8(&self.buf[..self.len]).unwrap_or("")
    }
}

/// Formats `value` base units in whole units: 1_500_000_000 with 9 decimals is `1.5`.
///
/// Trailing zeros of the fraction are dropped, so equal amounts always read the same. Returns
/// `None` when `decimals` exceeds [`MAX_DECIMALS`].
pub fn format_amount(value: u64, decimals: u8) -> Option<AmountString> {
    if decimals > MAX_DECIMALS {
        return None;
    }
    let decimals = usize::from(decimals);
    let mut digits = [b'0'; 20];
    let mut num_digits = 0usize;
    let mut rest = value;
    loop {
        digits[num_digits] = b'0' + (rest % 10) as u8;
        num_digits += 1;
        rest /= 10;
        if rest == 0 {
            break;
        }
    }
    // digits[i] is the digit of 10^i; positions past num_digits read as '0'.
    let digit = |i: usize| if i < num_digits { digits[i] } else { b'0' };
    let integer_digits = num_digits.saturating_sub(decimals).max(1);
    let trailing_zeros = (0..decimals).take_while(|&i| digit(i) == b'0').count();
    let fraction_digits = decimals - trailing_zeros;

    let mut out = AmountString {
        buf: [0; MAX_LEN],
        len: 0,
    };
    let mut push = |b: u8| {
        out.buf[out.len] = b;
        out.len += 1;
    };
    for i in (0..integer_digits).rev() {
        push(digit(decimals + i));
    }
    if fraction_digits > 0 {
        push(b'.');
        for i in 0..fraction_digits {
            push(digit(decimals - 1 - i));
        }
    }
    Some(out)
}
