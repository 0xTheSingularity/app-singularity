import struct

import pytest
from application_client.client import CLA, Errors, Ins, P1, P2, SingularityClient
from ragger.bip import CurveChoice, calculate_public_key_and_chaincode
from ragger.error import ExceptionRAPDU


def reference_address(path: str) -> bytes:
    """The SLIP-10 Ed25519 key of `path` under Speculos's test seed, computed by Ragger."""
    public_key, _ = calculate_public_key_and_chaincode(CurveChoice.Ed25519Slip, path=path)
    # Ragger prefixes the 32-byte key with 00.
    return bytes.fromhex(public_key)[-32:]


@pytest.mark.parametrize("path", ["m/44'/501'", "m/44'/501'/0'", "m/44'/501'/0'/0'", "m/44'/501'/7'/3'/2147483647'"])
def test_get_public_key(backend, path):
    assert SingularityClient(backend).get_public_key(path) == reference_address(path)


def test_get_public_key_confirm_accepted(backend, scenario_navigator):
    client = SingularityClient(backend)
    path = "m/44'/501'/0'/0'"
    with client.get_public_key_with_confirmation(path):
        scenario_navigator.address_review_approve()
    assert client.get_async_response().data == reference_address(path)


def test_get_public_key_confirm_refused(backend, scenario_navigator):
    client = SingularityClient(backend)
    with pytest.raises(ExceptionRAPDU) as e:
        with client.get_public_key_with_confirmation("m/44'/501'/0'/0'"):
            scenario_navigator.address_review_reject()
    assert e.value.status == Errors.SW_DENY
    assert len(e.value.data) == 0


@pytest.mark.parametrize(
    "path",
    ["m/44'/60'/0'/0'", "m/44'/501'/0'/0", "m/44'/501", "m/44'", "m/44'/501'/0'/0'/0'/0'"],
    ids=["other_coin", "unhardened_component", "unhardened_coin", "prefix_only", "too_deep"],
)
def test_get_public_key_path_not_allowed(backend, path):
    with pytest.raises(ExceptionRAPDU) as e:
        SingularityClient(backend).get_public_key(path)
    assert e.value.status == Errors.SW_INVALID_PATH


HARDENED = 0x8000_0000


@pytest.mark.parametrize(
    "path_data",
    [
        b"",
        struct.pack(">BII", 3, 44 | HARDENED, 501 | HARDENED),
        struct.pack(">BIIB", 2, 44 | HARDENED, 501 | HARDENED, 0),
    ],
    ids=["no_length", "missing_component", "trailing_byte"],
)
def test_get_public_key_malformed_path(backend, path_data):
    with pytest.raises(ExceptionRAPDU) as e:
        backend.exchange(cla=CLA, ins=Ins.GET_PUBLIC_KEY, p1=P1.START, p2=P2.LAST, data=path_data)
    assert e.value.status == Errors.SW_WRONG_APDU_LENGTH

