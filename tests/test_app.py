from pathlib import Path

import pytest
import tomli
from application_client.client import CLA, Errors, Ins, P2, SingularityClient
from ragger.error import ExceptionRAPDU
from ragger.navigator import NavInsID

MANIFEST = Path(__file__).parent.parent / "Cargo.toml"


def package() -> dict:
    with open(MANIFEST, "rb") as f:
        return tomli.load(f)["package"]


def test_app_name(backend):
    assert SingularityClient(backend).get_app_name().data == b"Singularity"


def test_version(backend):
    major, minor, patch = (int(part) for part in package()["version"].split("."))
    assert SingularityClient(backend).get_version().data == bytes([major, minor, patch])


def test_bolos_reports_manifest_name_and_version(backend):
    # GET_APP_AND_VERSION is answered by the OS from the installed app's metadata.
    rapdu = backend.exchange(cla=0xB0, ins=0x01, p1=0, p2=0)
    data = rapdu.data
    assert data[0] == 1
    name_len = data[1]
    name = data[2 : 2 + name_len].decode()
    version_len = data[2 + name_len]
    version = data[3 + name_len : 3 + name_len + version_len].decode()
    assert (name, version) == (package()["metadata"]["ledger"]["name"], package()["version"])


def test_main_menu(device, navigator, test_name, default_screenshot_path):
    if device.is_nano:
        instructions = [NavInsID.RIGHT_CLICK, NavInsID.RIGHT_CLICK, NavInsID.RIGHT_CLICK]
    else:
        instructions = [
            NavInsID.USE_CASE_HOME_SETTINGS,
            NavInsID.USE_CASE_SUB_SETTINGS_NEXT,
            NavInsID.USE_CASE_SUB_SETTINGS_EXIT,
        ]
    navigator.navigate_and_compare(
        default_screenshot_path, test_name, instructions, screen_change_before_first_instruction=False
    )


@pytest.mark.parametrize(
    "cla, ins, p1, p2, status",
    [
        (0xE1, Ins.GET_VERSION, 0, 0, Errors.SW_CLA_NOT_SUPPORTED),
        (CLA, 0x01, 0, 0, Errors.SW_INS_NOT_SUPPORTED),
        (CLA, Ins.GET_VERSION, 1, 0, Errors.SW_WRONG_P1P2),
        (CLA, Ins.GET_PUBLIC_KEY, 2, 0, Errors.SW_WRONG_P1P2),
        (CLA, Ins.SIGN_TX, 0, 0x01, Errors.SW_WRONG_P1P2),
    ],
    ids=["cla", "ins", "version_p1", "pubkey_p1", "sign_p2"],
)
def test_invalid_apdu_header(backend, cla, ins, p1, p2, status):
    with pytest.raises(ExceptionRAPDU) as e:
        backend.exchange(cla=cla, ins=ins, p1=p1, p2=p2)
    assert e.value.status == status


def test_sign_chunk_out_of_order(backend):
    with pytest.raises(ExceptionRAPDU) as e:
        backend.exchange(cla=CLA, ins=Ins.SIGN_TX, p1=1, p2=P2.MORE, data=b"\x00")
    assert e.value.status == Errors.SW_BAD_STATE

