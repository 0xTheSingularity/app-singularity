import pytest
from application_client import messages as m
from application_client.client import Errors, SingularityClient
from nacl.signing import VerifyKey
from ragger.error import ExceptionRAPDU
from ragger.navigator import NavIns, NavInsID
from solders.pubkey import Pubkey

PATH = "m/44'/501'/0'/0'"
# Touch position of the blind signing switch in the settings of touch devices.
BLIND_SIGNING_SWITCH = (200, 113)


def device_key(client: SingularityClient) -> Pubkey:
    return Pubkey(client.get_public_key(PATH))


def sign_and_approve(client, scenario_navigator, message: bytes, warning: bool = False) -> bytes:
    with client.sign(PATH, message):
        if warning:
            scenario_navigator.review_approve_with_warning()
        else:
            scenario_navigator.review_approve()
    signature = client.get_async_response().data
    assert len(signature) == 64
    return signature


def assert_valid(signer: Pubkey, message: bytes, signature: bytes) -> None:
    VerifyKey(bytes(signer)).verify(message, signature)


def enable_blind_signing(device, navigator) -> None:
    if device.is_nano:
        instructions = [
            NavInsID.RIGHT_CLICK,  # App settings
            NavInsID.BOTH_CLICK,  # Enter settings, on the blind signing switch
            NavInsID.BOTH_CLICK,  # Toggle it
            NavInsID.RIGHT_CLICK,  # Back
            NavInsID.BOTH_CLICK,  # Leave settings
            NavInsID.LEFT_CLICK,  # Home
        ]
    else:
        instructions = [
            NavInsID.USE_CASE_HOME_SETTINGS,
            NavIns(NavInsID.TOUCH, BLIND_SIGNING_SWITCH),
            NavInsID.USE_CASE_SUB_SETTINGS_EXIT,
        ]
    navigator.navigate(
        instructions, screen_change_before_first_instruction=False, screen_change_after_last_instruction=False
    )


def test_sign_sing_transfer(backend, scenario_navigator):
    client = SingularityClient(backend)
    signer = device_key(client)
    message = m.message(signer, m.sing_transfer(signer, 1_500_000_000))
    assert_valid(signer, message, sign_and_approve(client, scenario_navigator, message))


def test_sign_transfer_with_compute_budget(backend, scenario_navigator):
    client = SingularityClient(backend)
    signer = device_key(client)
    message = m.message(signer, *m.compute_budget(200_000, 5_000), m.sing_transfer(signer, 42))
    assert_valid(signer, message, sign_and_approve(client, scenario_navigator, message))


def test_sign_token_transfer(backend, scenario_navigator):
    client = SingularityClient(backend)
    signer = device_key(client)
    message = m.message(signer, m.token_transfer_checked(signer, amount=2_500_000, decimals=6))
    assert_valid(signer, message, sign_and_approve(client, scenario_navigator, message))


def test_sign_onebook_place(backend, scenario_navigator):
    client = SingularityClient(backend)
    signer = device_key(client)
    place = m.onebook_command(
        signer,
        m.PLACE,
        account=17,
        nonce=99,
        side=m.ASK,
        time_in_force=m.IOC,
        flags=m.POST_ONLY,
        price_ticks=12_345,
        quantity_lots=600,
    )
    message = m.message(signer, place)
    assert_valid(signer, message, sign_and_approve(client, scenario_navigator, message))


def test_sign_onebook_cancel(backend, scenario_navigator):
    client = SingularityClient(backend)
    signer = device_key(client)
    cancel = m.onebook_command(signer, m.CANCEL, account=17, nonce=100, order_slot=3, order_generation=8)
    message = m.message(signer, cancel)
    assert_valid(signer, message, sign_and_approve(client, scenario_navigator, message))


def test_sign_transfer_with_onebook_order(backend, scenario_navigator):
    """Solana refuses a message that calls OneBook, so this one is shown as SING only."""
    client = SingularityClient(backend)
    signer = device_key(client)
    cancel = m.onebook_command(signer, m.CANCEL, account=17, nonce=100, order_slot=3, order_generation=8)
    message = m.message(signer, m.sing_transfer(signer, 1_500_000_000), cancel)
    assert_valid(signer, message, sign_and_approve(client, scenario_navigator, message))


def test_sign_message_in_several_chunks(backend, scenario_navigator):
    client = SingularityClient(backend)
    signer = device_key(client)
    recipients = [m.fixed_address(f"recipient {n}") for n in range(6)]
    transfers = [m.sing_transfer(signer, 1_000 * (n + 1), recipient) for n, recipient in enumerate(recipients)]
    message = m.message(signer, *transfers)
    assert len(message) > 255
    assert_valid(signer, message, sign_and_approve(client, scenario_navigator, message))


def test_sign_as_second_signer_shows_fee_payer(backend, scenario_navigator):
    client = SingularityClient(backend)
    signer = device_key(client)
    fee_payer = m.fixed_address("fee payer")
    message = m.message(fee_payer, m.sing_transfer(signer, 3))
    assert_valid(signer, message, sign_and_approve(client, scenario_navigator, message))


def test_sign_refused(backend, scenario_navigator):
    client = SingularityClient(backend)
    signer = device_key(client)
    message = m.message(signer, m.sing_transfer(signer, 1))
    with pytest.raises(ExceptionRAPDU) as e:
        with client.sign(PATH, message):
            scenario_navigator.review_reject()
    assert e.value.status == Errors.SW_DENY
    assert len(e.value.data) == 0


def test_blind_signing_disabled_by_default(backend):
    client = SingularityClient(backend)
    signer = device_key(client)
    message = m.message(signer, m.unknown_program_call(signer))
    with pytest.raises(ExceptionRAPDU) as e:
        with client.sign(PATH, message):
            pass
    assert e.value.status == Errors.SW_BLIND_SIGNING_DISABLED


def test_blind_sign_when_enabled(backend, scenario_navigator, device, navigator):
    client = SingularityClient(backend)
    signer = device_key(client)
    enable_blind_signing(device, navigator)
    message = m.message(signer, m.unknown_program_call(signer))
    signature = sign_and_approve(client, scenario_navigator, message, warning=True)
    assert_valid(signer, message, signature)


def test_key_that_does_not_sign_is_refused(backend):
    client = SingularityClient(backend)
    other = m.fixed_address("someone else")
    message = m.message(other, m.sing_transfer(other, 1))
    with pytest.raises(ExceptionRAPDU) as e:
        with client.sign(PATH, message):
            pass
    assert e.value.status == Errors.SW_NOT_A_SIGNER


@pytest.mark.parametrize("cut", ["truncated", "trailing_byte"])
def test_malformed_message_is_refused(backend, cut):
    client = SingularityClient(backend)
    signer = device_key(client)
    message = m.message(signer, m.sing_transfer(signer, 1))
    message = message[:-1] if cut == "truncated" else message + b"\x00"
    with pytest.raises(ExceptionRAPDU) as e:
        with client.sign(PATH, message):
            pass
    assert e.value.status == Errors.SW_TX_PARSING_FAIL


def test_message_too_long_is_refused(backend):
    client = SingularityClient(backend)
    max_message_len = 1232 - 64 - 1
    with pytest.raises(ExceptionRAPDU) as e:
        with client.sign(PATH, b"\x01" * (max_message_len + 1)):
            pass
    assert e.value.status == Errors.SW_TX_WRONG_LENGTH
