//! Screens: home and settings, address verification and transaction review.

use crate::settings::Settings;
use alloc::{format, string::String, vec::Vec};
use eto_message::{
    encode_pubkey, format_amount, Instruction, OneBookCommand, OrderId, Pubkey, Side, TimeInForce,
    TokenProgram, NATIVE_DECIMALS, NATIVE_TICKER,
};
use ledger_device_sdk::include_gif;
use ledger_device_sdk::io::Comm;
use ledger_device_sdk::nbgl::{
    Field, NbglAddressReview, NbglGlyph, NbglHomeAndSettings, NbglReview,
};

#[cfg(ledger_device = "apex_p")]
const LOGO: NbglGlyph = NbglGlyph::from_include(include_gif!("glyphs/singularity_48x48.png", NBGL));
#[cfg(any(ledger_device = "stax", ledger_device = "flex"))]
const LOGO: NbglGlyph = NbglGlyph::from_include(include_gif!("glyphs/singularity_64x64.gif", NBGL));
#[cfg(any(ledger_device = "nanosplus", ledger_device = "nanox"))]
const LOGO: NbglGlyph = NbglGlyph::from_include(include_gif!("glyphs/home_nano.png", NBGL));

#[cfg(ledger_device = "apex_p")]
const ICON: NbglGlyph = NbglGlyph::from_include(include_gif!("glyphs/singularity_48x48.png", NBGL));
#[cfg(any(ledger_device = "stax", ledger_device = "flex"))]
const ICON: NbglGlyph = NbglGlyph::from_include(include_gif!("glyphs/singularity_64x64.gif", NBGL));
#[cfg(any(ledger_device = "nanosplus", ledger_device = "nanox"))]
const ICON: NbglGlyph = NbglGlyph::from_include(include_gif!("glyphs/home_nano.png", NBGL));

pub fn home() -> NbglHomeAndSettings {
    // Ordered by setting index: SETTING_BLIND_SIGNING comes first. Nano screens drop a
    // description longer than two lines, and the switch with it.
    let settings_strings = [["Blind signing", "Enable transaction blind signing."]];
    let mut settings = Settings;
    NbglHomeAndSettings::new()
        .glyph(&LOGO)
        // SAFETY: the only reference to the settings storage while the home screen is shown.
        .nvm_settings(unsafe { settings.get_mut() }, &settings_strings)
        .infos(
            "Singularity",
            env!("CARGO_PKG_VERSION"),
            env!("CARGO_PKG_AUTHORS"),
        )
}

/// Shows `address` for comparison with the host; true if the user confirmed it.
pub fn verify_address(comm: &mut Comm, address: &Pubkey) -> bool {
    NbglAddressReview::new()
        .glyph(&ICON)
        .review_title("Verify SING address")
        .show(comm, encode_pubkey(address).as_str())
}

/// Text fields of a review, in display order.
pub struct Fields(Vec<(&'static str, String)>);

impl Fields {
    /// Starts every review with a warning that the message is valid on Solana too, where it
    /// spends SOL and Solana tokens. A OneBook call is no exception: Solana does not have that
    /// program, but it charges the fee, which the message sets, for a program it cannot load.
    pub fn new() -> Self {
        let mut fields = Self(Vec::new());
        // Touch screens break lines inside words, so each line must fit the narrowest screen.
        fields.push("Network", "Singularity or Solana\n(cannot tell which)");
        fields
    }

    fn push(&mut self, name: &'static str, value: impl Into<String>) {
        self.0.push((name, value.into()));
    }

    fn address(&mut self, name: &'static str, key: &Pubkey) {
        self.push(name, encode_pubkey(key).as_str());
    }

    /// Adds the fields of `ix`. Returns `None` if an amount cannot be formatted: the
    /// transaction must then be refused, not shown without it.
    pub fn instruction(&mut self, ix: &Instruction) -> Option<()> {
        match *ix {
            Instruction::Transfer { from, to, lamports } => {
                let amount = format_amount(lamports, NATIVE_DECIMALS)?;
                self.push("Send", format!("{} {}", amount.as_str(), NATIVE_TICKER));
                self.address("To", to);
                self.address("From", from);
            }
            Instruction::AdvanceNonce {
                nonce_account,
                authority,
            } => {
                self.address("Durable nonce", nonce_account);
                self.address("Nonce authority", authority);
            }
            Instruction::ComputeUnitLimit(units) => {
                self.push("Compute unit limit", format!("{units}"))
            }
            Instruction::ComputeUnitPrice(price) => {
                self.push("Compute unit price", format!("{price} micro-lamports"))
            }
            Instruction::HeapFrame(bytes) => self.push("Heap frame", format!("{bytes} bytes")),
            Instruction::LoadedAccountsDataSizeLimit(bytes) => {
                self.push("Loaded data limit", format!("{bytes} bytes"))
            }
            Instruction::TokenTransfer {
                program,
                source,
                mint,
                destination,
                owner,
                amount,
                decimals,
            } => {
                self.push("Send token", format_amount(amount, decimals)?.as_str());
                self.address("Token mint", mint);
                if program == TokenProgram::Token2022 {
                    self.push("Token program", "Token-2022");
                }
                self.address("To token account", destination);
                self.address("From token account", source);
                self.address("Token owner", owner);
            }
            Instruction::OneBook { principal, command } => {
                self.onebook(&command);
                self.address("Trader", principal);
            }
            Instruction::OneBookRegister {
                principal,
                binding,
                account,
            } => {
                self.push("Register OneBook", format!("Account {account}"));
                self.address("Trader", principal);
                self.address("Binding", binding);
            }
        }
        Some(())
    }

    fn onebook(&mut self, command: &OneBookCommand) {
        let order = |o: &OrderId| format!("Slot {}, generation {}", o.slot, o.generation);
        match *command {
            OneBookCommand::Place {
                account,
                nonce,
                side,
                time_in_force,
                post_only,
                price,
                quantity,
            } => {
                self.push("Place order", side_text(side));
                self.order_terms(time_in_force, post_only, price, quantity);
                self.push("OneBook account", format!("{account}"));
                self.push("Command nonce", format!("{nonce}"));
            }
            OneBookCommand::Cancel {
                account,
                nonce,
                order: o,
            } => {
                self.push("Cancel order", order(&o));
                self.push("OneBook account", format!("{account}"));
                self.push("Command nonce", format!("{nonce}"));
            }
            OneBookCommand::Replace {
                account,
                nonce,
                order: o,
                side,
                time_in_force,
                post_only,
                price,
                quantity,
            } => {
                self.push("Replace order", order(&o));
                self.push("New side", side_text(side));
                self.order_terms(time_in_force, post_only, price, quantity);
                self.push("OneBook account", format!("{account}"));
                self.push("Command nonce", format!("{nonce}"));
            }
        }
    }

    fn order_terms(&mut self, tif: TimeInForce, post_only: bool, price: u32, quantity: u64) {
        self.push("Price", format!("{price} ticks"));
        self.push("Quantity", format!("{quantity} lots"));
        self.push(
            "Time in force",
            match tif {
                TimeInForce::Gtc => "Good till cancelled",
                TimeInForce::Ioc => "Immediate or cancel",
            },
        );
        self.push("Post only", if post_only { "Yes" } else { "No" });
    }

    pub fn fee_payer(&mut self, key: &Pubkey) {
        self.address("Fee payer", key);
    }

    /// Fields of a blind review: what the device can check without understanding the message.
    pub fn blind(&mut self, message_hash: &[u8; 32], signer: &Pubkey) {
        self.address("Message hash", message_hash);
        self.address("Signer", signer);
    }

    fn as_fields(&self) -> Vec<Field<'_>> {
        self.0
            .iter()
            .map(|(name, value)| Field {
                name,
                value: value.as_str(),
            })
            .collect()
    }
}

fn side_text(side: Side) -> &'static str {
    match side {
        Side::Bid => "Buy",
        Side::Ask => "Sell",
    }
}

/// Shows a review of `fields`; true if the user signed.
pub fn review(comm: &mut Comm, fields: &Fields, blind: bool) -> bool {
    let review = NbglReview::new()
        .titles("Review transaction", "", "Sign transaction")
        .glyph(&ICON);
    let review = if blind { review.blind() } else { review };
    review.show(comm, &fields.as_fields())
}
