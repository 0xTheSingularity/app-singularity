"""Generates tests/vectors.txt with solders, an implementation of the Solana message format
independent of the parser under test. Each line is `name hex`; tests/messages.rs holds the
expected decoding of each vector.

Run: python3 parser/tests/gen_vectors.py > parser/tests/vectors.txt
"""

import hashlib
import struct

from solders.address_lookup_table_account import AddressLookupTableAccount
from solders.compute_budget import set_compute_unit_limit, set_compute_unit_price
from solders.hash import Hash
from solders.instruction import AccountMeta, Instruction
from solders.message import Message, MessageV0, to_bytes_versioned
from solders.pubkey import Pubkey
from solders.system_program import (
    AdvanceNonceAccountParams,
    TransferParams,
    advance_nonce_account,
    transfer,
)

ONEBOOK = Pubkey(hashlib.sha256(b"ETO_ONEBOOK_NATIVE_PROGRAM_V1").digest())
TOKEN = Pubkey.from_string("TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA")
TOKEN_2022 = Pubkey.from_string("TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb")


def key(n: int) -> Pubkey:
    """Test address n: 32 bytes of value n, so tests can name it by its fill byte."""
    return Pubkey(bytes([n]) * 32)


PAYER, ALICE, BOB, MINT, SRC, DST, NONCE, BINDING, TABLE, OTHER = (key(n) for n in range(1, 11))
BLOCKHASH = Hash(bytes([0xBB]) * 32)


def emit(name: str, message) -> None:
    raw = to_bytes_versioned(message) if isinstance(message, MessageV0) else bytes(message)
    print(name, raw.hex())


def legacy(name, *ixs, payer=PAYER):
    emit(name, Message.new_with_blockhash(list(ixs), payer, BLOCKHASH))


def sing_transfer(lamports, src=PAYER, dst=BOB):
    return transfer(TransferParams(from_pubkey=src, to_pubkey=dst, lamports=lamports))


def token_transfer_checked(program, amount, decimals, tag=12):
    data = struct.pack("<BQB", tag, amount, decimals) if tag == 12 else struct.pack("<BQ", tag, amount)
    accounts = [
        AccountMeta(SRC, is_signer=False, is_writable=True),
        AccountMeta(MINT, is_signer=False, is_writable=False),
        AccountMeta(DST, is_signer=False, is_writable=True),
        AccountMeta(PAYER, is_signer=True, is_writable=False),
    ]
    if tag != 12:
        accounts.pop(1)
    return Instruction(program, data, accounts)


def onebook_frame(kind, account, nonce, side=0, tif=0, flags=0, slot=0, gen=0, price=0, qty=0):
    """The 40-byte frame of the ETO runtime's onebook-wire crate."""
    frame = struct.pack("<BBBBB3sIQIIIQ", 1, kind, side, tif, flags, b"\0\0\0", account, nonce, slot, gen, price, qty)
    assert len(frame) == 40
    return frame


def onebook(data, binding_writable=False, principal=PAYER):
    return Instruction(
        ONEBOOK,
        data,
        [
            AccountMeta(principal, is_signer=True, is_writable=True),
            AccountMeta(BINDING, is_signer=False, is_writable=binding_writable),
        ],
    )


legacy("sing_transfer", sing_transfer(1_500_000_000))
legacy(
    "budget_and_transfer",
    set_compute_unit_limit(200_000),
    set_compute_unit_price(5_000),
    sing_transfer(42),
)
emit("v0_transfer", MessageV0.try_compile(PAYER, [sing_transfer(7)], [], BLOCKHASH))
emit(
    "v0_lookup_transfer",
    MessageV0.try_compile(
        PAYER,
        [sing_transfer(7, dst=OTHER)],
        [AddressLookupTableAccount(TABLE, [OTHER])],
        BLOCKHASH,
    ),
)
legacy("token_transfer_checked", token_transfer_checked(TOKEN, 2_500_000, 6))
legacy("token2022_transfer_checked", token_transfer_checked(TOKEN_2022, 1, 0))
legacy("token_transfer_unchecked", token_transfer_checked(TOKEN, 5, 0, tag=3))
legacy(
    "durable_nonce_transfer",
    advance_nonce_account(AdvanceNonceAccountParams(nonce_pubkey=NONCE, authorized_pubkey=PAYER)),
    sing_transfer(1),
)
legacy(
    "onebook_place",
    onebook(onebook_frame(1, account=17, nonce=99, side=1, tif=1, flags=1, price=12_345, qty=600)),
)
legacy("onebook_cancel", onebook(onebook_frame(2, account=17, nonce=100, slot=3, gen=8)))
legacy(
    "onebook_replace",
    onebook(onebook_frame(3, account=17, nonce=101, side=0, tif=0, flags=0, slot=3, gen=8, price=7, qty=9)),
)
legacy("onebook_register", onebook(struct.pack("<B3sI", 2, b"\0\0\0", 17), binding_writable=True))
legacy("onebook_deposit", onebook(onebook_frame(4, account=17, nonce=1, qty=5)))
legacy("transfer_and_onebook_cancel", sing_transfer(5), onebook(onebook_frame(2, account=1, nonce=1, slot=3, gen=8)))
legacy("onebook_place_bad_flags", onebook(onebook_frame(1, account=1, nonce=1, flags=2, qty=1)))
legacy("onebook_place_writable_binding", onebook(onebook_frame(1, account=1, nonce=1, qty=1), binding_writable=True))
legacy("onebook_cancel_with_price", onebook(onebook_frame(2, account=1, nonce=1, price=1)))
legacy("unknown_program", Instruction(OTHER, b"\x01\x02", [AccountMeta(PAYER, True, True)]))
legacy(
    "legacy_borsh_transfer",
    Instruction(
        Pubkey.default(),
        struct.pack("<BQ", 2, 5),
        [AccountMeta(PAYER, True, True), AccountMeta(BOB, False, True)],
    ),
)
legacy("transfer_from_other_signer", sing_transfer(3, src=ALICE))
