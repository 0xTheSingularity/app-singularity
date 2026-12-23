"""APDU client of the Singularity app, as specified in doc/APDU.md."""

from collections.abc import Generator
from contextlib import contextmanager
from enum import IntEnum

from ragger.backend.interface import RAPDU, BackendInterface
from ragger.bip import pack_derivation_path

CLA = 0xE0
MAX_CHUNK_LEN = 255


class Ins(IntEnum):
    GET_VERSION = 0x03
    GET_APP_NAME = 0x04
    GET_PUBLIC_KEY = 0x05
    SIGN_TX = 0x06


class P1(IntEnum):
    START = 0x00
    DISPLAY = 0x01


class P2(IntEnum):
    LAST = 0x00
    MORE = 0x80


class Errors(IntEnum):
    SW_DENY = 0x6985
    SW_WRONG_P1P2 = 0x6A86
    SW_INS_NOT_SUPPORTED = 0x6D00
    SW_CLA_NOT_SUPPORTED = 0x6E00
    SW_TX_WRONG_LENGTH = 0xB004
    SW_TX_PARSING_FAIL = 0xB005
    SW_BAD_STATE = 0xB007
    SW_INVALID_PATH = 0xB00B
    SW_BLIND_SIGNING_DISABLED = 0xB00C
    SW_NOT_A_SIGNER = 0xB00D
    SW_WRONG_APDU_LENGTH = 0x6E03


def split(payload: bytes) -> list[bytes]:
    return [payload[i : i + MAX_CHUNK_LEN] for i in range(0, len(payload), MAX_CHUNK_LEN)] or [b""]


class SingularityClient:
    def __init__(self, backend: BackendInterface) -> None:
        self.backend = backend

    def get_version(self) -> RAPDU:
        return self.backend.exchange(cla=CLA, ins=Ins.GET_VERSION, p1=P1.START, p2=P2.LAST)

    def get_app_name(self) -> RAPDU:
        return self.backend.exchange(cla=CLA, ins=Ins.GET_APP_NAME, p1=P1.START, p2=P2.LAST)

    def get_public_key(self, path: str) -> bytes:
        rapdu = self.backend.exchange(
            cla=CLA, ins=Ins.GET_PUBLIC_KEY, p1=P1.START, p2=P2.LAST, data=pack_derivation_path(path)
        )
        return rapdu.data

    @contextmanager
    def get_public_key_with_confirmation(self, path: str) -> Generator[None, None, None]:
        with self.backend.exchange_async(
            cla=CLA, ins=Ins.GET_PUBLIC_KEY, p1=P1.DISPLAY, p2=P2.LAST, data=pack_derivation_path(path)
        ) as response:
            yield response

    @contextmanager
    def sign(self, path: str, message: bytes) -> Generator[None, None, None]:
        """Sends the path then the message in chunks; the review runs during the last one."""
        chunks = split(pack_derivation_path(path) + message)
        for index, chunk in enumerate(chunks[:-1]):
            self.backend.exchange(cla=CLA, ins=Ins.SIGN_TX, p1=index, p2=P2.MORE, data=chunk)
        with self.backend.exchange_async(
            cla=CLA, ins=Ins.SIGN_TX, p1=len(chunks) - 1, p2=P2.LAST, data=chunks[-1]
        ) as response:
            yield response

    def get_async_response(self) -> RAPDU | None:
        return self.backend.last_async_response
