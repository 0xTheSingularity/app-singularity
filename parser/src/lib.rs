//! Parser for Singularity (ETO) transaction messages.
//!
//! ETO transactions use the Solana message format: a legacy or v0 message whose exact bytes are
//! signed with Ed25519. [`Message::parse`] validates the whole message and [`decode`] recognises
//! the instructions the Ledger app can show in readable form. Anything else is left to blind
//! signing, which the app only allows when the user enabled it.
//!
//! The crate is `no_std`, allocation-free and zero-copy so that the same code runs on the device
//! and in host tests.

#![no_std]

#[cfg(test)]
extern crate std;

mod amount;
mod base58;
mod instruction;
mod message;

pub use amount::{format_amount, AmountString, MAX_DECIMALS};
pub use base58::{encode_pubkey, Base58Pubkey};
pub use instruction::{
    decode, runs_only_on_singularity, Instruction, OneBookCommand, OrderId, Side, TimeInForce,
    TokenProgram, COMPUTE_BUDGET_PROGRAM_ID, ONEBOOK_PROGRAM_ID, RECENT_BLOCKHASHES_SYSVAR_ID,
    SYSTEM_PROGRAM_ID, TOKEN_2022_PROGRAM_ID, TOKEN_PROGRAM_ID,
};
pub use message::{CompiledInstruction, Instructions, Message, ParseError, Version};

/// Size of an Ed25519 public key, which is also an account address.
pub const PUBKEY_LEN: usize = 32;
/// An account address.
pub type Pubkey = [u8; PUBKEY_LEN];

/// Ticker of the native coin.
pub const NATIVE_TICKER: &str = "SING";
/// Ticker shown when the message is also valid on Solana, where the same transfer moves SOL.
pub const NATIVE_TICKER_ANY_CHAIN: &str = "SING or SOL";
/// Decimals of the native coin: one SING is 10^9 lamports. SOL has the same.
pub const NATIVE_DECIMALS: u8 = 9;
