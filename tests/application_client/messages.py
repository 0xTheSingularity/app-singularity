"""ETO transaction messages for the tests, built with solders (an independent implementation of
the Solana message format) and the OneBook frame layout of the ETO runtime's onebook-wire crate."""

import hashlib
import struct

from solders.compute_budget import set_compute_unit_limit, set_compute_unit_price
from solders.hash import Hash
from solders.instruction import AccountMeta, Instruction
from solders.message import Message
from solders.pubkey import Pubkey
from solders.system_program import TransferParams, transfer

ONEBOOK_PROGRAM = Pubkey(hashlib.sha256(b"ETO_ONEBOOK_NATIVE_PROGRAM_V1").digest())
TOKEN_PROGRAM = Pubkey.from_string("TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA")
LAMPORTS_PER_SING = 1_000_000_000



def fixed_address(label: str) -> Pubkey:
    """A fixed address that only these tests use."""
    return Pubkey(hashlib.sha256(label.encode()).digest())


BLOCKHASH = Hash(hashlib.sha256(b"blockhash").digest())
RECIPIENT = fixed_address("recipient")
MINT = fixed_address("mint")
SOURCE_TOKEN_ACCOUNT = fixed_address("source token account")
DESTINATION_TOKEN_ACCOUNT = fixed_address("destination token account")
ONEBOOK_BINDING = fixed_address("onebook binding")
UNKNOWN_PROGRAM = Pubkey.from_string("BPFLoaderUpgradeab1e11111111111111111111111")

PLACE, CANCEL = 1, 2
BID, ASK = 0, 1
GTC, IOC = 0, 1
POST_ONLY = 1


def message(payer: Pubkey, *instructions: Instruction) -> bytes:
    return bytes(Message.new_with_blockhash(list(instructions), payer, BLOCKHASH))


def sing_transfer(sender: Pubkey, sing_lamports: int, recipient: Pubkey = RECIPIENT) -> Instruction:
    return transfer(TransferParams(from_pubkey=sender, to_pubkey=recipient, lamports=sing_lamports))


def compute_budget(limit: int, micro_lamports: int) -> list[Instruction]:
    return [set_compute_unit_limit(limit), set_compute_unit_price(micro_lamports)]


def token_transfer_checked(owner: Pubkey, amount: int, decimals: int) -> Instruction:
    transfer_checked = 12
    return Instruction(
        TOKEN_PROGRAM,
        struct.pack("<BQB", transfer_checked, amount, decimals),
        [
            AccountMeta(SOURCE_TOKEN_ACCOUNT, is_signer=False, is_writable=True),
            AccountMeta(MINT, is_signer=False, is_writable=False),
            AccountMeta(DESTINATION_TOKEN_ACCOUNT, is_signer=False, is_writable=True),
            AccountMeta(owner, is_signer=True, is_writable=False),
        ],
    )


def onebook_command(
    trader: Pubkey,
    kind: int,
    account: int,
    nonce: int,
    side: int = BID,
    time_in_force: int = GTC,
    flags: int = 0,
    order_slot: int = 0,
    order_generation: int = 0,
    price_ticks: int = 0,
    quantity_lots: int = 0,
) -> Instruction:
    version = 1
    reserved = b"\0" * 3
    frame = struct.pack(
        "<BBBBB3sIQIIIQ",
        version,
        kind,
        side,
        time_in_force,
        flags,
        reserved,
        account,
        nonce,
        order_slot,
        order_generation,
        price_ticks,
        quantity_lots,
    )
    assert len(frame) == 40
    return Instruction(
        ONEBOOK_PROGRAM,
        frame,
        [
            AccountMeta(trader, is_signer=True, is_writable=True),
            AccountMeta(ONEBOOK_BINDING, is_signer=False, is_writable=False),
        ],
    )


def unknown_program_call(signer: Pubkey) -> Instruction:
    return Instruction(UNKNOWN_PROGRAM, b"\x07\x00", [AccountMeta(signer, is_signer=True, is_writable=True)])
