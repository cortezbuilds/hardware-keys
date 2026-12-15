# SPDX-License-Identifier: GPL-3.0-only
"""Identification rules for the two pinned Pico reference paths."""

import re

from .. import UsbId


class OpenPGP:
    usb = UsbId(0x2E8A, 0x10FF)
    # These permit entry to the corresponding checks. PIV and touch still
    # require the combined build's application and per-operation preflights.
    capabilities = frozenset({"openpgp", "piv", "touch", "firmware-compare"})
    # The reviewed N05–N08 combined application, separate from the M01 image.
    source = ("Pico OpenPGP 9b232765dc32 · SDK c9a722795cc8 · ESP-IDF v5.5 · "
              "software AES + button and OpenSC patches (hardware-keys f66c79a)")
    digest = "13d12b4ac7e033859f34149a58465db0a7cba910654035eff86372eed978becc"
    size = 571_360

    # SDK usb_descriptors.c, CCID + WebCCID, no HID or LWIP.
    interfaces = ((0x0B, 54), (0xFF, 53))
    endpoints = ({0x01: 2, 0x81: 2, 0x82: 3}, {0x03: 2, 0x83: 2})
    # pico-openpgp/src/openpgp/openpgp.c, atr_openpgp without its length byte.
    atr = bytes.fromhex("3bda18ff81b1fe751f030031f573c001600090001c")
    aid_prefix = "D276000124010304FFFE"
    aid_pattern = aid_prefix + r"[0-9A-F]{8}0000"

    @staticmethod
    def valid_serial(serial):
        return bool(re.fullmatch("[0-9A-F]{16}", serial or "") and int(serial, 16))

    @classmethod
    def matches_mac(cls, serial, mac):
        return (cls.valid_serial(serial) and len(mac) == 6 and mac not in (bytes(6), b"\xff" * 6)
                and serial[:12] == mac[::-1].hex().upper())

    @classmethod
    def aid(cls, serial):
        if not cls.valid_serial(serial):
            raise ValueError("invalid_usb_identity")
        return bytes.fromhex(cls.aid_prefix + serial[:8] + "0000")

    @staticmethod
    def valid_reader(name):
        # Never admit a line break or directive into scdaemon.conf.
        return bool(re.fullmatch(
            r"(?:Pol Henarejos )?Pico (?:OpenPGP|Key) [a-zA-Z0-9 ._\[\]()-]+", name))


class Fido:
    usb = UsbId(0x2E8A, 0x10FE)
    capabilities = frozenset({"fido2"})
    pin_retries = 8
    # TinyUSB TUD_HID_REPORT_DESC_FIDO_U2F(64), without a report ID.
    report = bytes.fromhex("06d0f10901a1010920150026ff007508954081020921150026ff00750895409102c0")

    @staticmethod
    def valid_serial(serial):
        return bool(re.fullmatch("[0-9a-fA-F]{16}", serial or "") and int(serial, 16))
