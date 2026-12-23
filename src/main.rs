//! Ledger app for the Singularity (ETO) chain.
//!
//! The wire protocol is specified in `doc/APDU.md`; keep it in sync with [`Instruction`] and
//! [`AppSW`].

#![no_std]
#![no_main]

extern crate alloc;

mod keys;
mod settings;
mod sign;
mod ui;

use alloc::vec::Vec;
use core::str::FromStr;
use keys::{public_key, Bip32Path, MAX_PATH_LEN};
use ledger_device_sdk::io::{
    self, init_comm, ApduHeader, Comm, CommandResponse, Reply, StatusWords,
};
use ledger_device_sdk::nbgl::{NbglReviewStatus, StatusType};

ledger_device_sdk::set_panic!(ledger_device_sdk::exiting_panic);
ledger_device_sdk::define_comm!(COMM);

const CLA: u8 = 0xe0;
const INS_GET_VERSION: u8 = 0x03;
const INS_GET_APP_NAME: u8 = 0x04;
const INS_GET_PUBKEY: u8 = 0x05;
const INS_SIGN_TX: u8 = 0x06;

/// P1 of GET_PUBKEY asking to show the address for verification.
const P1_GET_PUBKEY_DISPLAY: u8 = 0x01;
/// P2 of the last SIGN_TX chunk.
const P2_SIGN_TX_LAST: u8 = 0x00;
/// P2 of every SIGN_TX chunk but the last.
const P2_SIGN_TX_MORE: u8 = 0x80;
/// P1 of the first SIGN_TX chunk; later chunks count up from it.
const P1_SIGN_TX_START: u8 = 0x00;
/// Derivation path then message.
const MAX_SIGN_TX_LEN: usize = 1 + 4 * MAX_PATH_LEN + sign::MAX_MESSAGE_LEN;

/// Status words. `0xB0xx` codes are this app's own.
#[repr(u16)]
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum AppSW {
    Deny = 0x6985,
    WrongP1P2 = 0x6A86,
    InsNotSupported = 0x6D00,
    CommError = 0x6F00,
    TxDisplayFail = 0xB001,
    TxWrongLength = 0xB004,
    TxParsingFail = 0xB005,
    TxHashFail = 0xB006,
    BadState = 0xB007,
    TxSignFail = 0xB008,
    KeyDeriveFail = 0xB009,
    VersionParsingFail = 0xB00A,
    InvalidPath = 0xB00B,
    /// The message needs blind signing, which is disabled in the settings.
    BlindSigningDisabled = 0xB00C,
    /// The key of the path does not sign the message.
    NotASigner = 0xB00D,
    WrongApduLength = StatusWords::BadLen as u16,
    Ok = 0x9000,
}

impl From<AppSW> for Reply {
    fn from(sw: AppSW) -> Reply {
        Reply(sw as u16)
    }
}

impl From<io::CommError> for AppSW {
    fn from(_: io::CommError) -> Self {
        AppSW::CommError
    }
}

#[derive(Clone, Copy, Debug)]
enum Instruction {
    GetVersion,
    GetAppName,
    GetPubkey { display: bool },
    SignTx { chunk: u8, more: bool },
}

impl TryFrom<ApduHeader> for Instruction {
    type Error = AppSW;

    /// Validates INS, P1 and P2. The SDK checks CLA, see [`Comm::set_expected_cla`].
    fn try_from(h: ApduHeader) -> Result<Self, AppSW> {
        match (h.ins, h.p1, h.p2) {
            (INS_GET_VERSION, 0, 0) => Ok(Instruction::GetVersion),
            (INS_GET_APP_NAME, 0, 0) => Ok(Instruction::GetAppName),
            (INS_GET_PUBKEY, p1 @ (0 | P1_GET_PUBKEY_DISPLAY), 0) => Ok(Instruction::GetPubkey {
                display: p1 == P1_GET_PUBKEY_DISPLAY,
            }),
            (INS_SIGN_TX, chunk, p2 @ (P2_SIGN_TX_LAST | P2_SIGN_TX_MORE)) => {
                Ok(Instruction::SignTx {
                    chunk,
                    more: p2 == P2_SIGN_TX_MORE,
                })
            }
            (INS_GET_VERSION..=INS_SIGN_TX, _, _) => Err(AppSW::WrongP1P2),
            (_, _, _) => Err(AppSW::InsNotSupported),
        }
    }
}

/// SIGN_TX data reassembled from its chunks.
#[derive(Default)]
struct Chunks {
    data: Vec<u8>,
    /// P1 of the expected chunk, `None` when no payload is pending.
    next: Option<u8>,
}

impl Chunks {
    fn push(&mut self, p1: u8, data: &[u8]) -> Result<(), AppSW> {
        if p1 == P1_SIGN_TX_START {
            self.data.clear();
        } else if self.next != Some(p1) {
            return Err(AppSW::BadState);
        }
        let len = self
            .data
            .len()
            .checked_add(data.len())
            .ok_or(AppSW::TxWrongLength)?;
        if len > MAX_SIGN_TX_LEN {
            return Err(AppSW::TxWrongLength);
        }
        self.data.extend_from_slice(data);
        self.next = Some(p1.checked_add(1).ok_or(AppSW::TxWrongLength)?);
        Ok(())
    }
}

#[no_mangle]
extern "C" fn sample_main(_arg0: u32) {
    let comm = init_comm(&COMM);
    comm.set_expected_cla(CLA);
    let mut home = ui::home();
    home.show_and_return();

    let mut chunks = Chunks::default();
    loop {
        let command = comm.next_command();
        let ins = match command.decode::<Instruction>() {
            Ok(ins) => ins,
            Err(sw) => {
                chunks = Chunks::default();
                let _ = comm.send(&[], sw);
                continue;
            }
        };
        let status = match handle_apdu(command, ins, &mut chunks) {
            Ok(reply) => {
                let _ = reply.send(AppSW::Ok);
                AppSW::Ok
            }
            Err(sw) => {
                let _ = comm.send(&[], sw);
                sw
            }
        };
        if !matches!(ins, Instruction::SignTx { more: true, .. }) || status != AppSW::Ok {
            chunks = Chunks::default();
        }

        // After a review, tell the user how it ended, then go back home.
        let shown = match (ins, status) {
            (Instruction::GetPubkey { display: true }, AppSW::Ok | AppSW::Deny) => {
                Some(StatusType::Address)
            }
            (Instruction::SignTx { more: false, .. }, AppSW::Ok | AppSW::Deny) => {
                Some(StatusType::Transaction)
            }
            (Instruction::SignTx { more: false, .. }, AppSW::BlindSigningDisabled) => {
                home.show_and_return();
                None
            }
            _ => None,
        };
        if let Some(status_type) = shown {
            NbglReviewStatus::new()
                .status_type(status_type)
                .show(comm, status == AppSW::Ok);
            home.show_and_return();
        }
    }
}

fn handle_apdu<'a>(
    command: io::Command<'a>,
    ins: Instruction,
    chunks: &mut Chunks,
) -> Result<CommandResponse<'a>, AppSW> {
    match ins {
        Instruction::GetVersion => {
            let (major, minor, patch) =
                parse_version(env!("CARGO_PKG_VERSION")).ok_or(AppSW::VersionParsingFail)?;
            let mut response = command.into_response();
            response.append(&[major, minor, patch])?;
            Ok(response)
        }
        Instruction::GetAppName => {
            let mut response = command.into_response();
            response.append(b"Singularity")?;
            Ok(response)
        }
        Instruction::GetPubkey { display } => {
            let (path, rest) = Bip32Path::parse(command.get_data())?;
            if !rest.is_empty() {
                return Err(AppSW::WrongApduLength);
            }
            let address = public_key(&path.private_key())?;
            let comm: &mut Comm = command.into_comm();
            if display && !ui::verify_address(comm, &address) {
                return Err(AppSW::Deny);
            }
            let mut response = comm.begin_response();
            response.append(&address)?;
            Ok(response)
        }
        Instruction::SignTx { chunk, more } => {
            chunks.push(chunk, command.get_data())?;
            if more {
                return Ok(command.into_response());
            }
            sign::handler_sign_tx(command.into_comm(), &chunks.data)
        }
    }
}

fn parse_version(version: &str) -> Option<(u8, u8, u8)> {
    let mut parts = version.split('.');
    let major = u8::from_str(parts.next()?).ok()?;
    let minor = u8::from_str(parts.next()?).ok()?;
    let patch = u8::from_str(parts.next()?).ok()?;
    parts.next().is_none().then_some((major, minor, patch))
}
