//! Decoding of messages built by solders (see gen_vectors.py), plus malformed messages.

use eto_message::*;

/// Test address `n`, as gen_vectors.py builds it.
fn key(n: u8) -> Pubkey {
    [n; 32]
}
const PAYER: u8 = 1;
const ALICE: u8 = 2;
const BOB: u8 = 3;
const MINT: u8 = 4;
const SRC: u8 = 5;
const DST: u8 = 6;
const NONCE: u8 = 7;
const BINDING: u8 = 8;

fn vector(name: &str) -> Vec<u8> {
    let line = include_str!("vectors.txt")
        .lines()
        .find(|l| l.split(' ').next() == Some(name))
        .unwrap_or_else(|| panic!("no vector {name}"));
    let hex = line.split(' ').nth(1).unwrap();
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}

/// Decodes every instruction of a vector; `None` entries are instructions left to blind signing.
fn decoded(bytes: &[u8]) -> Vec<Option<Instruction<'_>>> {
    let msg = Message::parse(bytes).expect("vector parses");
    msg.instructions().map(|ix| decode(&msg, &ix)).collect()
}

#[test]
fn sing_transfer() {
    let bytes = vector("sing_transfer");
    let msg = Message::parse(&bytes).unwrap();
    assert_eq!(msg.version, Version::Legacy);
    assert_eq!(*msg.fee_payer(), key(PAYER));
    assert_eq!(*msg.recent_blockhash, [0xBB; 32]);
    assert_eq!(msg.signer_index(&key(PAYER)), Some(0));
    assert_eq!(msg.signer_index(&key(BOB)), None);
    assert_eq!(
        decoded(&bytes),
        [Some(Instruction::Transfer {
            from: &key(PAYER),
            to: &key(BOB),
            lamports: 1_500_000_000
        })]
    );
}

#[test]
fn compute_budget_then_transfer() {
    let bytes = vector("budget_and_transfer");
    assert_eq!(
        decoded(&bytes),
        [
            Some(Instruction::ComputeUnitLimit(200_000)),
            Some(Instruction::ComputeUnitPrice(5_000)),
            Some(Instruction::Transfer {
                from: &key(PAYER),
                to: &key(BOB),
                lamports: 42
            }),
        ]
    );
}

#[test]
fn v0_message_without_lookups_is_clear_signed() {
    let bytes = vector("v0_transfer");
    let msg = Message::parse(&bytes).unwrap();
    assert_eq!(msg.version, Version::V0);
    assert_eq!(msg.num_lookup_accounts, 0);
    assert_eq!(
        decoded(&bytes),
        [Some(Instruction::Transfer {
            from: &key(PAYER),
            to: &key(BOB),
            lamports: 7
        })]
    );
}

#[test]
fn account_from_lookup_table_is_not_clear_signed() {
    let bytes = vector("v0_lookup_transfer");
    assert_eq!(Message::parse(&bytes).unwrap().num_lookup_accounts, 1);
    assert_eq!(decoded(&bytes), [None]);
}

#[test]
fn token_transfer_checked() {
    let bytes = vector("token_transfer_checked");
    assert_eq!(
        decoded(&bytes),
        [Some(Instruction::TokenTransfer {
            program: TokenProgram::Token,
            source: &key(SRC),
            mint: &key(MINT),
            destination: &key(DST),
            owner: &key(PAYER),
            amount: 2_500_000,
            decimals: 6
        })]
    );
    let bytes = vector("token2022_transfer_checked");
    assert!(matches!(
        decoded(&bytes)[..],
        [Some(Instruction::TokenTransfer {
            program: TokenProgram::Token2022,
            amount: 1,
            decimals: 0,
            ..
        })]
    ));
}

#[test]
fn token_transfer_without_decimals_is_not_clear_signed() {
    assert_eq!(decoded(&vector("token_transfer_unchecked")), [None]);
}

#[test]
fn durable_nonce() {
    let bytes = vector("durable_nonce_transfer");
    assert_eq!(
        decoded(&bytes)[0],
        Some(Instruction::AdvanceNonce {
            nonce_account: &key(NONCE),
            authority: &key(PAYER)
        })
    );
}

#[test]
fn onebook_commands() {
    let principal = &key(PAYER);
    let cases = [
        (
            "onebook_place",
            OneBookCommand::Place {
                account: 17,
                nonce: 99,
                side: Side::Ask,
                time_in_force: TimeInForce::Ioc,
                post_only: true,
                price: 12_345,
                quantity: 600,
            },
        ),
        (
            "onebook_cancel",
            OneBookCommand::Cancel {
                account: 17,
                nonce: 100,
                order: OrderId {
                    slot: 3,
                    generation: 8,
                },
            },
        ),
        (
            "onebook_replace",
            OneBookCommand::Replace {
                account: 17,
                nonce: 101,
                order: OrderId {
                    slot: 3,
                    generation: 8,
                },
                side: Side::Bid,
                time_in_force: TimeInForce::Gtc,
                post_only: false,
                price: 7,
                quantity: 9,
            },
        ),
    ];
    for (name, command) in cases {
        let bytes = vector(name);
        assert_eq!(
            decoded(&bytes),
            [Some(Instruction::OneBook { principal, command })],
            "{name}"
        );
    }
    let bytes = vector("onebook_register");
    assert_eq!(
        decoded(&bytes),
        [Some(Instruction::OneBookRegister {
            principal,
            binding: &key(BINDING),
            account: 17
        })]
    );
}

#[test]
fn only_a_onebook_call_ties_a_message_to_singularity() {
    let bound = |name: &str| runs_only_on_singularity(&Message::parse(&vector(name)).unwrap());
    assert!(bound("onebook_cancel"));
    assert!(bound("transfer_and_onebook_cancel"));
    // Solana accepts these as they are.
    for name in [
        "sing_transfer",
        "v0_transfer",
        "budget_and_transfer",
        "token_transfer_checked",
    ] {
        assert!(!bound(name), "{name}");
    }
}

#[test]
fn onebook_frames_the_runtime_refuses_are_not_clear_signed() {
    for name in [
        "onebook_deposit",
        "onebook_place_bad_flags",
        "onebook_place_writable_binding",
        "onebook_cancel_with_price",
    ] {
        assert_eq!(decoded(&vector(name)), [None], "{name}");
    }
}

#[test]
fn other_programs_and_encodings_are_not_clear_signed() {
    assert_eq!(decoded(&vector("unknown_program")), [None]);
    // ETO's older one-byte-tag System encoding would decode as a transfer on chain.
    assert_eq!(decoded(&vector("legacy_borsh_transfer")), [None]);
}

#[test]
fn transfer_signed_by_another_account() {
    let bytes = vector("transfer_from_other_signer");
    let msg = Message::parse(&bytes).unwrap();
    assert_eq!(msg.num_signers(), 2);
    assert_eq!(msg.signer_index(&key(ALICE)), Some(1));
    assert_eq!(
        decoded(&bytes),
        [Some(Instruction::Transfer {
            from: &key(ALICE),
            to: &key(BOB),
            lamports: 3
        })]
    );
}

#[test]
fn malformed_messages_are_refused() {
    let good = vector("sing_transfer");
    let parse = |bytes: &[u8]| Message::parse(bytes).err();

    for len in 0..good.len() {
        assert!(
            parse(&good[..len]).is_some(),
            "prefix of {len} bytes parsed"
        );
    }
    let mut trailing = good.clone();
    trailing.push(0);
    assert_eq!(parse(&trailing), Some(ParseError::TrailingBytes));

    let mut v1 = good.clone();
    v1.insert(0, 0x81);
    assert_eq!(parse(&v1), Some(ParseError::UnsupportedVersion(1)));

    // Header: 1 signer, 0 read-only signed, 1 read-only unsigned; 3 keys at offset 3.
    let mut no_signer = good.clone();
    no_signer[0] = 0;
    assert_eq!(parse(&no_signer), Some(ParseError::InvalidHeader));
    let mut fee_payer_readonly = good.clone();
    fee_payer_readonly[1] = 1;
    assert_eq!(parse(&fee_payer_readonly), Some(ParseError::InvalidHeader));

    // The key count 3 written as the two-byte alias 0x83 0x00.
    let mut alias = good.clone();
    alias.splice(3..4, [0x83, 0x00]);
    assert_eq!(parse(&alias), Some(ParseError::NonCanonicalLength));

    let mut duplicate = good.clone();
    duplicate.copy_within(4..36, 36);
    assert_eq!(parse(&duplicate), Some(ParseError::DuplicateAccount));

    // The single instruction starts after header (3), keys (1 + 96), blockhash (32), count (1).
    let ix = 3 + 1 + 96 + 32 + 1;
    let mut fee_payer_program = good.clone();
    fee_payer_program[ix] = 0;
    assert_eq!(
        parse(&fee_payer_program),
        Some(ParseError::InvalidProgramIndex)
    );
    let mut missing_account = good.clone();
    missing_account[ix + 2] = 3;
    assert_eq!(
        parse(&missing_account),
        Some(ParseError::InvalidAccountIndex)
    );
}

#[test]
fn base58_addresses() {
    let cases: [(&Pubkey, &str); 4] = [
        (&SYSTEM_PROGRAM_ID, "11111111111111111111111111111111"),
        (
            &TOKEN_PROGRAM_ID,
            "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA",
        ),
        (
            &COMPUTE_BUDGET_PROGRAM_ID,
            "ComputeBudget111111111111111111111111111111",
        ),
        (
            &ONEBOOK_PROGRAM_ID,
            "6qDkg8jZpfY2LT8y5PxjDoBS17zzFTW5XGCRn5jpdZ1y",
        ),
    ];
    for (key, text) in cases {
        assert_eq!(encode_pubkey(key).as_str(), text);
    }
    // 44 characters, the longest encoding of 32 bytes.
    assert_eq!(
        encode_pubkey(&[0xff; 32]).as_str(),
        "JEKNVnkbo3jma5nREBBJCDoXFVeKkD56V3xKrvRmWxFG"
    );
}

#[test]
fn amounts() {
    let cases: [(u64, u8, &str); 9] = [
        (0, 9, "0"),
        (1, 9, "0.000000001"),
        (1_500_000_000, 9, "1.5"),
        (1_000_000_000, 9, "1"),
        (100, 3, "0.1"),
        (1_234_567, 0, "1234567"),
        (u64::MAX, 0, "18446744073709551615"),
        (u64::MAX, 19, "1.8446744073709551615"),
        (u64::MAX, MAX_DECIMALS, "0.000018446744073709551615"),
    ];
    for (value, decimals, text) in cases {
        assert_eq!(
            format_amount(value, decimals).unwrap().as_str(),
            text,
            "{value} {decimals}"
        );
    }
    assert!(format_amount(1, MAX_DECIMALS + 1).is_none());
}
