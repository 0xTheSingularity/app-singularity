//! SIGN_TX: review then sign a transaction message.

use crate::keys::{public_key, Bip32Path};
use crate::settings::Settings;
use crate::ui::{self, Fields};
use crate::AppSW;
use eto_message::{
    decode, runs_only_on_singularity, Message, NATIVE_TICKER, NATIVE_TICKER_ANY_CHAIN,
};
use ledger_device_sdk::hash::{sha2::Sha2_256, HashInit};
use ledger_device_sdk::io::{Comm, CommandResponse};
use ledger_device_sdk::nbgl::NbglStatus;

/// Largest message the chain accepts: Solana's 1232-byte packet less one signature and its count.
pub const MAX_MESSAGE_LEN: usize = 1232 - 64 - 1;
/// More instructions than this are not clear-signed: the review would be too long to read.
const MAX_CLEAR_INSTRUCTIONS: usize = 8;

/// How the message will be reviewed.
enum Review {
    /// Every instruction is shown in full.
    Clear,
    /// The user reviews the message hash only.
    Blind,
}

/// Reviews `payload`, the derivation path then the message, and returns its Ed25519 signature
/// if the user approves.
///
/// Blind signing is offered only when enabled in the settings; otherwise the user is told how
/// to enable it and the request is refused.
pub fn handler_sign_tx<'a>(
    comm: &'a mut Comm,
    payload: &[u8],
) -> Result<CommandResponse<'a>, AppSW> {
    let (path, message_bytes) = Bip32Path::parse(payload)?;
    if message_bytes.len() > MAX_MESSAGE_LEN {
        return Err(AppSW::TxWrongLength);
    }
    let message = Message::parse(message_bytes).map_err(|_| AppSW::TxParsingFail)?;

    let key = path.private_key();
    let signer = public_key(&key)?;
    if message.signer_index(&signer).is_none() {
        return Err(AppSW::NotASigner);
    }

    let mut fields = Fields::default();
    let mut review = if message.num_instructions() <= MAX_CLEAR_INSTRUCTIONS {
        Review::Clear
    } else {
        Review::Blind
    };
    if let Review::Clear = review {
        let ticker = if runs_only_on_singularity(&message) {
            NATIVE_TICKER
        } else {
            fields.any_chain();
            NATIVE_TICKER_ANY_CHAIN
        };
        for ix in message.instructions() {
            let Some(instruction) = decode(&message, &ix) else {
                review = Review::Blind;
                break;
            };
            fields
                .instruction(&instruction, ticker)
                .ok_or(AppSW::TxDisplayFail)?;
        }
    }
    if let Review::Blind = review {
        if !Settings.blind_signing_enabled() {
            NbglStatus::new()
                .text("Blind signing must be enabled in Settings")
                .show(comm, false);
            return Err(AppSW::BlindSigningDisabled);
        }
        let mut hash = [0u8; 32];
        Sha2_256::new()
            .hash(message_bytes, &mut hash)
            .map_err(|_| AppSW::TxHashFail)?;
        fields = Fields::default();
        fields.any_chain();
        fields.blind(&hash, &signer);
    }
    if *message.fee_payer() != signer {
        fields.fee_payer(message.fee_payer());
    }

    if !ui::review(comm, &fields, matches!(review, Review::Blind)) {
        return Err(AppSW::Deny);
    }
    let (signature, len) = key.sign(message_bytes).map_err(|_| AppSW::TxSignFail)?;
    let mut response = comm.begin_response();
    response.append(&signature[..len as usize])?;
    Ok(response)
}
