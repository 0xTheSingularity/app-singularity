use crate::{Pubkey, PUBKEY_LEN};

/// Solana's limit on the accounts one message can reference, set by its `u8` account indices.
const MAX_ACCOUNTS: usize = 256;
/// Top bit of the first byte, set for versioned messages.
const VERSION_PREFIX: u8 = 0x80;

/// Why a message was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ParseError {
    /// The bytes end before the message does.
    Truncated,
    /// Bytes follow the end of the message.
    TrailingBytes,
    /// A compact-u16 length is longer than needed or above `u16::MAX`.
    NonCanonicalLength,
    /// A versioned message of a version other than 0.
    UnsupportedVersion(u8),
    /// The header counts are inconsistent with each other or with the account list.
    InvalidHeader,
    /// The message references more than 256 accounts.
    TooManyAccounts,
    /// The same address appears twice among the static account keys.
    DuplicateAccount,
    /// An instruction's program is not a static account other than the fee payer.
    InvalidProgramIndex,
    /// An instruction references an account beyond those of the message.
    InvalidAccountIndex,
    /// An address lookup table selects no account.
    EmptyLookup,
}

/// Format of a message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Version {
    Legacy,
    V0,
}

/// A validated message, borrowing the bytes it was parsed from.
///
/// Construction checks every rule the chain applies before execution, so the accessors cannot
/// fail on a parsed message.
#[derive(Clone, Copy, Debug)]
pub struct Message<'a> {
    pub version: Version,
    num_required_signatures: u8,
    num_readonly_signed: u8,
    num_readonly_unsigned: u8,
    keys: &'a [u8],
    fee_payer: &'a Pubkey,
    pub recent_blockhash: &'a [u8; 32],
    instructions: &'a [u8],
    num_instructions: u16,
    /// Number of accounts loaded from address lookup tables, which the device cannot resolve.
    pub num_lookup_accounts: usize,
}

/// One instruction of a message, with its account indices resolved against the message.
#[derive(Clone, Copy, Debug)]
pub struct CompiledInstruction<'a> {
    pub program_id_index: u8,
    pub accounts: &'a [u8],
    pub data: &'a [u8],
}

struct Reader<'a> {
    bytes: &'a [u8],
}

impl<'a> Reader<'a> {
    fn take(&mut self, len: usize) -> Result<&'a [u8], ParseError> {
        let (head, tail) = self
            .bytes
            .split_at_checked(len)
            .ok_or(ParseError::Truncated)?;
        self.bytes = tail;
        Ok(head)
    }

    fn u8(&mut self) -> Result<u8, ParseError> {
        Ok(self.take(1)?[0])
    }

    /// Reads Solana's compact-u16 ("short vec") length, refusing aliases of a shorter encoding.
    fn compact_u16(&mut self) -> Result<usize, ParseError> {
        let mut value: usize = 0;
        for i in 0..3 {
            let byte = self.u8()?;
            value |= usize::from(byte & 0x7f) << (7 * i);
            let last = byte & 0x80 == 0;
            if i > 0 && byte == 0 {
                return Err(ParseError::NonCanonicalLength);
            }
            if last {
                return if value > usize::from(u16::MAX) {
                    Err(ParseError::NonCanonicalLength)
                } else {
                    Ok(value)
                };
            }
        }
        Err(ParseError::NonCanonicalLength)
    }

    fn compact_slice(&mut self, item_len: usize) -> Result<(&'a [u8], usize), ParseError> {
        let count = self.compact_u16()?;
        let len = count.checked_mul(item_len).ok_or(ParseError::Truncated)?;
        Ok((self.take(len)?, count))
    }
}

impl<'a> Message<'a> {
    /// Parses and validates a whole message. Every byte must belong to the message.
    pub fn parse(bytes: &'a [u8]) -> Result<Self, ParseError> {
        let mut r = Reader { bytes };
        let first = r.u8()?;
        let (version, num_required_signatures) = if first & VERSION_PREFIX != 0 {
            match first & !VERSION_PREFIX {
                0 => (Version::V0, r.u8()?),
                v => return Err(ParseError::UnsupportedVersion(v)),
            }
        } else {
            (Version::Legacy, first)
        };
        let num_readonly_signed = r.u8()?;
        let num_readonly_unsigned = r.u8()?;

        let (keys, num_keys) = r.compact_slice(PUBKEY_LEN)?;
        if num_keys > MAX_ACCOUNTS {
            return Err(ParseError::TooManyAccounts);
        }
        // The fee payer is the first signer and must be writable.
        if num_readonly_signed >= num_required_signatures
            || usize::from(num_required_signatures) + usize::from(num_readonly_unsigned) > num_keys
        {
            return Err(ParseError::InvalidHeader);
        }
        // The header check above guarantees at least one signer, hence one key.
        let fee_payer: &Pubkey = keys
            .get(..PUBKEY_LEN)
            .and_then(|k| k.try_into().ok())
            .ok_or(ParseError::InvalidHeader)?;
        let blockhash: &[u8; 32] = r.take(32)?.try_into().map_err(|_| ParseError::Truncated)?;

        let num_instructions = r.compact_u16()?;
        let mut parsed = 0usize;
        let mut ix_spans = 0usize;
        // First pass: find the end of the instruction list. Indices are checked once the number
        // of lookup accounts is known.
        let instructions_body = r.bytes;
        while parsed < num_instructions {
            let before = r.bytes.len();
            r.u8()?;
            r.compact_slice(1)?;
            r.compact_slice(1)?;
            ix_spans += before - r.bytes.len();
            parsed += 1;
        }
        let instructions = &instructions_body[..ix_spans];

        let mut num_lookup_accounts = 0usize;
        if version == Version::V0 {
            let num_lookups = r.compact_u16()?;
            for _ in 0..num_lookups {
                r.take(PUBKEY_LEN)?;
                let (_, writable) = r.compact_slice(1)?;
                let (_, readonly) = r.compact_slice(1)?;
                if writable + readonly == 0 {
                    return Err(ParseError::EmptyLookup);
                }
                num_lookup_accounts += writable + readonly;
                if num_keys + num_lookup_accounts > MAX_ACCOUNTS {
                    return Err(ParseError::TooManyAccounts);
                }
            }
        }
        if !r.bytes.is_empty() {
            return Err(ParseError::TrailingBytes);
        }

        let message = Message {
            version,
            num_required_signatures,
            num_readonly_signed,
            num_readonly_unsigned,
            keys,
            fee_payer,
            recent_blockhash: blockhash,
            instructions,
            num_instructions: num_instructions as u16,
            num_lookup_accounts,
        };
        message.check_keys_unique()?;
        let total_accounts = num_keys + num_lookup_accounts;
        for ix in message.instructions() {
            let program = usize::from(ix.program_id_index);
            if program == 0 || program >= num_keys {
                return Err(ParseError::InvalidProgramIndex);
            }
            if ix
                .accounts
                .iter()
                .any(|&a| usize::from(a) >= total_accounts)
            {
                return Err(ParseError::InvalidAccountIndex);
            }
        }
        Ok(message)
    }

    fn check_keys_unique(&self) -> Result<(), ParseError> {
        for i in 0..self.num_keys() {
            for j in i + 1..self.num_keys() {
                if self.key(i) == self.key(j) {
                    return Err(ParseError::DuplicateAccount);
                }
            }
        }
        Ok(())
    }

    /// Number of account keys stored in the message itself.
    pub fn num_keys(&self) -> usize {
        self.keys.len() / PUBKEY_LEN
    }

    /// Number of signatures the transaction needs.
    pub fn num_signers(&self) -> usize {
        usize::from(self.num_required_signatures)
    }

    /// The static account key at `index`, `None` for an account loaded from a lookup table.
    pub fn key(&self, index: usize) -> Option<&'a Pubkey> {
        let start = index.checked_mul(PUBKEY_LEN)?;
        self.keys.get(start..start + PUBKEY_LEN)?.try_into().ok()
    }

    /// The account that pays the fees.
    pub fn fee_payer(&self) -> &'a Pubkey {
        self.fee_payer
    }

    /// Whether the account at `index` signs the transaction.
    pub fn is_signer(&self, index: usize) -> bool {
        index < usize::from(self.num_required_signatures)
    }

    /// Whether the static account at `index` is writable. Accounts from lookup tables report
    /// `false`: their writability is not resolved on the device.
    pub fn is_writable(&self, index: usize) -> bool {
        let signers = usize::from(self.num_required_signatures);
        if index < signers {
            index < signers - usize::from(self.num_readonly_signed)
        } else {
            index < self.num_keys() - usize::from(self.num_readonly_unsigned)
        }
    }

    /// Index of `key` among the signers, if it signs the transaction.
    pub fn signer_index(&self, key: &Pubkey) -> Option<usize> {
        (0..self.num_signers()).find(|&i| self.key(i) == Some(key))
    }

    /// The instructions, in execution order.
    pub fn instructions(&self) -> Instructions<'a> {
        Instructions {
            bytes: self.instructions,
            remaining: self.num_instructions,
        }
    }

    /// Number of instructions.
    pub fn num_instructions(&self) -> usize {
        usize::from(self.num_instructions)
    }
}

/// Iterator over the instructions of a parsed [`Message`].
pub struct Instructions<'a> {
    bytes: &'a [u8],
    remaining: u16,
}

impl<'a> Iterator for Instructions<'a> {
    type Item = CompiledInstruction<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.remaining == 0 {
            return None;
        }
        let mut r = Reader { bytes: self.bytes };
        let program_id_index = r.u8().ok()?;
        let (accounts, _) = r.compact_slice(1).ok()?;
        let (data, _) = r.compact_slice(1).ok()?;
        self.bytes = r.bytes;
        self.remaining -= 1;
        Some(CompiledInstruction {
            program_id_index,
            accounts,
            data,
        })
    }
}
