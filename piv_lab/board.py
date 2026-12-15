"""One disposable M1 board. Select OpenPGP and bind its keys before entering PIV."""

from contextlib import contextmanager

from yubikit.core import TRANSPORT
from yubikit.core.smartcard import ApduError, SW, SmartCardConnection
from yubikit.piv import PivSession, SLOT

from acceptance.isolation import require
from device_profiles import OPENPGP
from usb_checks import ATR, SELECT, middleware
from usb_checks.__main__ import target

SLOT_ID = SLOT.SIGNATURE


class Connection(SmartCardConnection):
    transport = TRANSPORT.USB

    def __init__(self, card):
        self.card = card

    def send_and_receive(self, apdu):
        data, hi, lo = self.card.transmit(list(apdu))
        return bytes(data), (hi << 8) | lo


@contextmanager
def board(port, fingerprints):
    require(OPENPGP.supports("piv"), "unsupported-profile")
    with target(port) as dev:
        serial = dev.serial_number
    reader = middleware.only_reader(middleware.readers())
    card = reader.createConnection()
    try:
        card.connect()
        require(bytes(card.getATR()) == ATR, "wrong-atr")
        link = Connection(card)
        _, status = link.send_and_receive(SELECT)
        require(status == SW.OK, "wrong-application")
        aid, status = link.send_and_receive(bytes.fromhex("00ca004f00"))
        require(status == SW.OK and aid == OPENPGP.adapter.aid(serial), "wrong-device")
        keys, status = link.send_and_receive(bytes.fromhex("00ca00c500"))
        require(status == SW.OK and len(fingerprints) == 3 and
                keys == bytes.fromhex("".join(fingerprints)), "wrong-openpgp-keys")
        yield PivSession(link)
    finally:
        card.release()


def check_free(piv):
    # Absent certificate alone cannot establish that the private key is absent.
    for read, missing in ((piv.get_slot_metadata, SW.REFERENCE_DATA_NOT_FOUND),
                          (piv.get_certificate, SW.FILE_NOT_FOUND)):
        try:
            read(SLOT_ID)
        except ApduError as exc:
            require(exc.sw == missing, "indeterminate-slot")
        else:
            require(False, "occupied-slot")


def pin_ready(piv):
    pin = piv.get_pin_metadata()
    require(pin.default_value and pin.attempts_remaining == pin.total_attempts == 3,
            "unexpected-piv-credential-state")
