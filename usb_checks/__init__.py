"""USB gates for the pinned ESP32-S3 OpenPGP lab build."""

import struct
import time

# pico-openpgp/src/openpgp/openpgp.c, atr_openpgp (without its length byte).
ATR = bytes.fromhex("3bda18ff81b1fe751f030031f573c001600090001c")
SELECT = bytes.fromhex("00a4040006d27600012401")
HEADER = struct.Struct("<BIBBBBB")
STANDARD, WEB = 0, 1
# SDK src/usb/usb_descriptors.c, CCID + WebCCID, no HID or LWIP.
ENDPOINTS = ({0x01: 2, 0x81: 2, 0x82: 3}, {0x03: 2, 0x83: 2})


class CheckFailed(Exception):
    """Fixed diagnostic codes only. Device input must never be interpolated."""


def require(condition, reason):
    if not condition:
        raise CheckFailed(reason)


def check_descriptors(config):
    interfaces = list(config)
    require(len(interfaces) == 2, "interface_count")
    for number, (kind, size) in enumerate(((0x0B, 54), (0xFF, 53))):
        itf = interfaces[number]
        require((itf.bInterfaceNumber, itf.bAlternateSetting, itf.bInterfaceClass,
                 itf.bInterfaceSubClass, itf.bInterfaceProtocol) == (number, 0, kind, 0, 0),
                "interface_type")
        extra = bytes(itf.extra_descriptors)
        require(len(extra) == size and extra[:5] == bytes([size, 0x21, 0x10, 1, 0]),
                "ccid_descriptor")
        eps = list(itf)
        require(len(eps) == len(ENDPOINTS[number]) and
                {ep.bEndpointAddress: ep.bmAttributes for ep in eps} == ENDPOINTS[number]
                and all(ep.wMaxPacketSize == 64 for ep in eps), "endpoint_layout")


def exchange(device, interface, seq, command, payload=b""):
    """Use one three-second budget for both the write and the bulk reply."""
    out = 0x01 if interface == STANDARD else 0x03
    request = HEADER.pack(command, len(payload), 0, seq, 0, 0, 0) + payload
    start = time.monotonic()
    written = device.write(out, request, timeout=3000)
    require(written == len(request), "short_write")
    remaining = int((start + 3 - time.monotonic()) * 1000)
    require(remaining > 0, "write_timeout")
    reply = bytes(device.read(out | 0x80, 2048, timeout=remaining))
    elapsed = time.monotonic() - start
    require(elapsed <= 3, "reply_timeout")
    require(len(reply) >= HEADER.size, "short_reply")
    kind, length, slot, echoed, status, error, param = HEADER.unpack_from(reply)
    data = reply[HEADER.size:]
    require(length == len(data), "reply_length")
    require(slot == 0 and echoed == seq, "slot_or_sequence")
    require(error == 0 and param == 0, "ccid_error_or_chain")
    if command == 0x65:
        require(kind == 0x81 and not data and status in (0, 1), "slot_status")
    else:
        require(kind == 0x80 and status == 0, "data_block")
    return data, status, round(elapsed * 1000, 3)


def slot_status(device):
    timings, states = [], []
    for seq in range(1, 11):
        _, status, elapsed = exchange(device, STANDARD, seq, 0x65)
        timings.append(elapsed)
        states.append(status)
    _, web_status, web_elapsed = exchange(device, WEB, 11, 0x65)
    require(all(s == web_status for s in states), "inconsistent_slot_status")
    return {"standard_ms": timings, "web_ms": web_elapsed, "slot_status": web_status}


def select_openpgp(device):
    atr, _, _ = exchange(device, STANDARD, 12, 0x62)
    require(atr == ATR, "unexpected_atr")
    response, _, _ = exchange(device, STANDARD, 13, 0x6F, SELECT)
    require(response.endswith(b"\x90\x00"), "select_status")
    return {"atr_matches": True, "select_sw": "9000"}
