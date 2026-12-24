//! Recognition of the instructions the app clear-signs.
//!
//! [`decode`] returns `None` for anything it does not fully understand, including a known
//! program called with an unexpected data length or account list: such an instruction can
//! only be signed blind.

use crate::message::{CompiledInstruction, Message};
use crate::Pubkey;

pub const SYSTEM_PROGRAM_ID: Pubkey = [0; 32];
pub const COMPUTE_BUDGET_PROGRAM_ID: Pubkey = [
    0x03, 0x06, 0x46, 0x6f, 0xe5, 0x21, 0x17, 0x32, 0xff, 0xec, 0xad, 0xba, 0x72, 0xc3, 0x9b, 0xe7,
    0xbc, 0x8c, 0xe5, 0xbb, 0xc5, 0xf7, 0x12, 0x6b, 0x2c, 0x43, 0x9b, 0x3a, 0x40, 0x00, 0x00, 0x00,
];
pub const TOKEN_PROGRAM_ID: Pubkey = [
    0x06, 0xdd, 0xf6, 0xe1, 0xd7, 0x65, 0xa1, 0x93, 0xd9, 0xcb, 0xe1, 0x46, 0xce, 0xeb, 0x79, 0xac,
    0x1c, 0xb4, 0x85, 0xed, 0x5f, 0x5b, 0x37, 0x91, 0x3a, 0x8c, 0xf5, 0x85, 0x7e, 0xff, 0x00, 0xa9,
];
pub const TOKEN_2022_PROGRAM_ID: Pubkey = [
    0x06, 0xdd, 0xf6, 0xe1, 0xee, 0x75, 0x8f, 0xde, 0x18, 0x42, 0x5d, 0xbc, 0xe4, 0x6c, 0xcd, 0xda,
    0xb6, 0x1a, 0xfc, 0x4d, 0x83, 0xb9, 0x0d, 0x27, 0xfe, 0xbd, 0xf9, 0x28, 0xd8, 0xa1, 0x8b, 0xfc,
];
pub const RECENT_BLOCKHASHES_SYSVAR_ID: Pubkey = [
    0x06, 0xa7, 0xd5, 0x17, 0x19, 0x2c, 0x56, 0x8e, 0xe0, 0x8a, 0x84, 0x5f, 0x73, 0xd2, 0x97, 0x88,
    0xcf, 0x03, 0x5c, 0x31, 0x45, 0xb2, 0x1a, 0xb3, 0x44, 0xd8, 0x06, 0x2e, 0xa9, 0x40, 0x00, 0x00,
];
/// SHA-256 of `ETO_ONEBOOK_NATIVE_PROGRAM_V1`, pinned by the ETO runtime.
pub const ONEBOOK_PROGRAM_ID: Pubkey = [
    0x56, 0xa4, 0xbb, 0xbc, 0x74, 0x3f, 0x93, 0x71, 0x96, 0x94, 0xf8, 0x4c, 0x56, 0x18, 0x2e, 0x11,
    0x1b, 0x96, 0x03, 0xcb, 0x49, 0x3b, 0x2d, 0xbe, 0x12, 0x80, 0x57, 0xc8, 0xb7, 0x77, 0x78, 0x08,
];

// System program instructions, bincode-encoded with a u32 tag.
const SYSTEM_TRANSFER: u32 = 2;
const SYSTEM_ADVANCE_NONCE: u32 = 4;

// Compute Budget instructions, one tag byte then little-endian fields.
const CB_REQUEST_HEAP_FRAME: u8 = 1;
const CB_SET_COMPUTE_UNIT_LIMIT: u8 = 2;
const CB_SET_COMPUTE_UNIT_PRICE: u8 = 3;
const CB_SET_LOADED_ACCOUNTS_DATA_SIZE_LIMIT: u8 = 4;

const TOKEN_TRANSFER_CHECKED: u8 = 12;

// OneBook: a 40-byte command frame starting with its version, or an 8-byte registration.
const ONEBOOK_COMMAND_LEN: usize = 40;
const ONEBOOK_COMMAND_VERSION: u8 = 1;
const ONEBOOK_REGISTER_TAG: u8 = 2;
const ONEBOOK_REGISTER_LEN: usize = 8;
const ONEBOOK_POST_ONLY: u8 = 1;
const ONEBOOK_KIND_PLACE: u8 = 1;
const ONEBOOK_KIND_CANCEL: u8 = 2;
const ONEBOOK_KIND_REPLACE: u8 = 3;

/// Which SPL token program an instruction calls.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TokenProgram {
    Token,
    Token2022,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Side {
    /// Buy.
    Bid,
    /// Sell.
    Ask,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TimeInForce {
    /// Good till cancelled.
    Gtc,
    /// Immediate or cancel.
    Ioc,
}

/// A resting order: its slot in the book and the generation of that slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OrderId {
    pub slot: u32,
    pub generation: u32,
}

/// A OneBook trading command. Prices are in ticks and quantities in lots of the instance the
/// account belongs to: the device cannot know their scale, so they are shown as integers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OneBookCommand {
    Place {
        account: u32,
        nonce: u64,
        side: Side,
        time_in_force: TimeInForce,
        post_only: bool,
        price: u32,
        quantity: u64,
    },
    Cancel {
        account: u32,
        nonce: u64,
        order: OrderId,
    },
    Replace {
        account: u32,
        nonce: u64,
        order: OrderId,
        side: Side,
        time_in_force: TimeInForce,
        post_only: bool,
        price: u32,
        quantity: u64,
    },
}

/// An instruction the app can show in full.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Instruction<'a> {
    /// Moves `lamports` of the native coin: SING, or SOL if the message is executed on Solana.
    Transfer {
        from: &'a Pubkey,
        to: &'a Pubkey,
        lamports: u64,
    },
    /// Uses a durable nonce instead of a recent blockhash.
    AdvanceNonce {
        nonce_account: &'a Pubkey,
        authority: &'a Pubkey,
    },
    ComputeUnitLimit(u32),
    /// Priority fee, in micro-lamports per compute unit.
    ComputeUnitPrice(u64),
    HeapFrame(u32),
    LoadedAccountsDataSizeLimit(u32),
    TokenTransfer {
        program: TokenProgram,
        source: &'a Pubkey,
        mint: &'a Pubkey,
        destination: &'a Pubkey,
        owner: &'a Pubkey,
        amount: u64,
        decimals: u8,
    },
    OneBook {
        principal: &'a Pubkey,
        command: OneBookCommand,
    },
    /// Binds `principal` to a OneBook financial account.
    OneBookRegister {
        principal: &'a Pubkey,
        binding: &'a Pubkey,
        account: u32,
    },
}

/// Static account `n` of the instruction, with its signer and writable flags. `None` when the
/// account comes from a lookup table, so the device cannot show it.
struct Account<'a> {
    key: &'a Pubkey,
    signer: bool,
    writable: bool,
}

fn accounts<'a, const N: usize>(
    msg: &Message<'a>,
    ix: &CompiledInstruction<'a>,
) -> Option<[Account<'a>; N]> {
    if ix.accounts.len() != N {
        return None;
    }
    let mut out: [Option<Account<'a>>; N] = [const { None }; N];
    for (slot, &index) in out.iter_mut().zip(ix.accounts) {
        let index = usize::from(index);
        *slot = Some(Account {
            key: msg.key(index)?,
            signer: msg.is_signer(index),
            writable: msg.is_writable(index),
        });
    }
    // Every slot was filled: the length was checked above.
    Some(out.map(|a| a.unwrap_or_else(|| unreachable!())))
}

fn u32_at(data: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        data.get(offset..offset + 4)?.try_into().ok()?,
    ))
}

fn u64_at(data: &[u8], offset: usize) -> Option<u64> {
    Some(u64::from_le_bytes(
        data.get(offset..offset + 8)?.try_into().ok()?,
    ))
}

/// Recognises `ix`, `None` if it cannot be clear-signed.
pub fn decode<'a>(msg: &Message<'a>, ix: &CompiledInstruction<'a>) -> Option<Instruction<'a>> {
    let program = msg.key(usize::from(ix.program_id_index))?;
    match *program {
        SYSTEM_PROGRAM_ID => decode_system(msg, ix),
        COMPUTE_BUDGET_PROGRAM_ID => decode_compute_budget(ix),
        TOKEN_PROGRAM_ID => decode_token(msg, ix, TokenProgram::Token),
        TOKEN_2022_PROGRAM_ID => decode_token(msg, ix, TokenProgram::Token2022),
        ONEBOOK_PROGRAM_ID => decode_onebook(msg, ix),
        _ => None,
    }
}

/// True if only Singularity can execute `msg`, because it calls OneBook at the top level.
///
/// Singularity and Solana share keys and message format, and a message names no chain. Solana
/// refuses a message as a whole when one of its programs does not exist there, and nobody can
/// deploy a program at the OneBook address: it is a hash, not a key pair.
pub fn runs_only_on_singularity(msg: &Message<'_>) -> bool {
    msg.instructions()
        .any(|ix| msg.key(usize::from(ix.program_id_index)) == Some(&ONEBOOK_PROGRAM_ID))
}

fn decode_system<'a>(msg: &Message<'a>, ix: &CompiledInstruction<'a>) -> Option<Instruction<'a>> {
    // ETO also accepts an older encoding with a one-byte tag; only the canonical Solana encoding
    // is recognised, so a legacy frame cannot be shown as something else.
    match u32_at(ix.data, 0)? {
        SYSTEM_TRANSFER if ix.data.len() == 12 => {
            let [from, to] = accounts::<2>(msg, ix)?;
            if !from.signer || !from.writable || !to.writable {
                return None;
            }
            Some(Instruction::Transfer {
                from: from.key,
                to: to.key,
                lamports: u64_at(ix.data, 4)?,
            })
        }
        SYSTEM_ADVANCE_NONCE if ix.data.len() == 4 => {
            let [nonce, sysvar, authority] = accounts::<3>(msg, ix)?;
            if !nonce.writable || *sysvar.key != RECENT_BLOCKHASHES_SYSVAR_ID || !authority.signer {
                return None;
            }
            Some(Instruction::AdvanceNonce {
                nonce_account: nonce.key,
                authority: authority.key,
            })
        }
        _ => None,
    }
}

fn decode_compute_budget<'a>(ix: &CompiledInstruction<'a>) -> Option<Instruction<'a>> {
    if !ix.accounts.is_empty() {
        return None;
    }
    let (&tag, args) = ix.data.split_first()?;
    match (tag, args.len()) {
        (CB_REQUEST_HEAP_FRAME, 4) => Some(Instruction::HeapFrame(u32_at(args, 0)?)),
        (CB_SET_COMPUTE_UNIT_LIMIT, 4) => Some(Instruction::ComputeUnitLimit(u32_at(args, 0)?)),
        (CB_SET_COMPUTE_UNIT_PRICE, 8) => Some(Instruction::ComputeUnitPrice(u64_at(args, 0)?)),
        (CB_SET_LOADED_ACCOUNTS_DATA_SIZE_LIMIT, 4) => {
            Some(Instruction::LoadedAccountsDataSizeLimit(u32_at(args, 0)?))
        }
        _ => None,
    }
}

fn decode_token<'a>(
    msg: &Message<'a>,
    ix: &CompiledInstruction<'a>,
    program: TokenProgram,
) -> Option<Instruction<'a>> {
    // TransferChecked carries the mint's decimals, which the program verifies, so the amount
    // shown is the amount moved. Multisig owners and transfer-hook accounts add accounts and are
    // not recognised.
    match ix.data {
        [TOKEN_TRANSFER_CHECKED, rest @ ..] if rest.len() == 9 => {
            let [source, mint, destination, owner] = accounts::<4>(msg, ix)?;
            if !source.writable || !destination.writable || !owner.signer {
                return None;
            }
            Some(Instruction::TokenTransfer {
                program,
                source: source.key,
                mint: mint.key,
                destination: destination.key,
                owner: owner.key,
                amount: u64_at(rest, 0)?,
                decimals: rest[8],
            })
        }
        _ => None,
    }
}

fn decode_onebook<'a>(msg: &Message<'a>, ix: &CompiledInstruction<'a>) -> Option<Instruction<'a>> {
    let [principal, binding] = accounts::<2>(msg, ix)?;
    if !principal.signer || binding.signer || principal.key == binding.key {
        return None;
    }
    match *ix.data.first()? {
        ONEBOOK_COMMAND_VERSION if ix.data.len() == ONEBOOK_COMMAND_LEN => {
            // Trading reads the binding, registration creates it.
            if binding.writable {
                return None;
            }
            Some(Instruction::OneBook {
                principal: principal.key,
                command: decode_onebook_command(ix.data)?,
            })
        }
        ONEBOOK_REGISTER_TAG if ix.data.len() == ONEBOOK_REGISTER_LEN => {
            if ix.data[1..4] != [0, 0, 0] || !principal.writable || !binding.writable {
                return None;
            }
            Some(Instruction::OneBookRegister {
                principal: principal.key,
                binding: binding.key,
                account: u32_at(ix.data, 4)?,
            })
        }
        _ => None,
    }
}

/// Decodes a 40-byte command frame with the rules of the ETO runtime's decoder: unused fields of
/// each kind must be zero, so that two different frames never mean the same command. Deposit and
/// Withdraw (kinds 4 and 5) are not activated on chain and are not recognised.
fn decode_onebook_command(f: &[u8]) -> Option<OneBookCommand> {
    let zero =
        |range: core::ops::Range<usize>| f.get(range).is_some_and(|b| b.iter().all(|&x| x == 0));
    if !zero(5..8) {
        return None;
    }
    let account = u32_at(f, 8)?;
    let nonce = u64_at(f, 12)?;
    let order = OrderId {
        slot: u32_at(f, 20)?,
        generation: u32_at(f, 24)?,
    };
    let price = u32_at(f, 28)?;
    let quantity = u64_at(f, 32)?;
    let side = || match f[2] {
        0 => Some(Side::Bid),
        1 => Some(Side::Ask),
        _ => None,
    };
    let time_in_force = || match f[3] {
        0 => Some(TimeInForce::Gtc),
        1 => Some(TimeInForce::Ioc),
        _ => None,
    };
    let post_only = || match f[4] {
        0 => Some(false),
        ONEBOOK_POST_ONLY => Some(true),
        _ => None,
    };
    match f[1] {
        ONEBOOK_KIND_PLACE => {
            if !zero(20..28) {
                return None;
            }
            Some(OneBookCommand::Place {
                account,
                nonce,
                side: side()?,
                time_in_force: time_in_force()?,
                post_only: post_only()?,
                price,
                quantity,
            })
        }
        ONEBOOK_KIND_CANCEL => {
            if !zero(2..5) || !zero(28..40) {
                return None;
            }
            Some(OneBookCommand::Cancel {
                account,
                nonce,
                order,
            })
        }
        ONEBOOK_KIND_REPLACE => Some(OneBookCommand::Replace {
            account,
            nonce,
            order,
            side: side()?,
            time_in_force: time_in_force()?,
            post_only: post_only()?,
            price,
            quantity,
        }),
        _ => None,
    }
}
