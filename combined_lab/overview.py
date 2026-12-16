# SPDX-License-Identifier: GPL-3.0-only
"""Read one previously verified combined fixture in a fresh supervised process."""

from datetime import timedelta
from hashlib import sha256
import resource

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from cryptography.hazmat.primitives.serialization import Encoding
from fido2 import cbor
from fido2.ctap2.base import Info

from acceptance.isolation import Stop, require
from oath_lab import applet
from piv_lab import certificates
from . import cards, fido, packets, service
from .target import Binding


# Only SELECT, public data and public-key reads. In particular 47 81 reads a
# public point while 47 80 would generate a key. No VERIFY, even without data.
_READS = frozenset({
    applet._SELECT, applet._LIST,
    *(b"\0\xa4\4\0" + bytes([len(aid)]) + aid + b"\0" for aid in (cards.PGP, cards.PIV)),
    *(bytes([0, 0xCA, 0, tag, 0]) for tag in (0x4F, 0x6E, 0x7A)),
    *(bytes([0, 0x47, 0x81, 0, 2, role, 0, 0]) for role in cards.ROLES),
    *(bytes([0, 0xF7, 0, slot, 0]) for slot in (0x80, 0x81, 0x9B, 0x9C)),
    *(b"\0\xcb\x3f\xff\5" + tag + b"\0" for tag in (cards.TAG_9C, bytes.fromhex("5c035fc102"))),
})


def _openpgp(send):
    cards.pgp(send)
    data = cards.send(send, 0xCA, 0, 0x6E)
    require(len(data) == 257 and data.startswith(cards.HEADER), "pgp-profile")
    # The pinned 6E template ends in the three creation dates, key origins
    # and touch policies. All dates refer to the same enrollment.
    stamp = data[-32:-28]
    require(stamp not in (bytes(4), b"\xff" * 4), "pgp-date")
    points = tuple(cards.public_point(cards.send(send, 0x47, 0x81, 0, bytes([role, 0])))
                   for role in cards.ROLES)
    keys = packets.key_packets(points, int.from_bytes(stamp, "big"))
    expected = cards.HEADER + b"".join(packets.fingerprints(keys)) + b"\xc6\x3c" + bytes(60)
    expected += b"\xcd\x0c" + stamp * 3 + bytes.fromhex("de06010102010301d6020020d7020020d8020020")
    require(data == expected, "pgp-metadata")
    counter = cards.send(send, 0xCA, 0, 0x7A)
    require(len(counter) == 7 and counter[:4] == b"\x7a\5\x93\3", "pgp-counter")
    count = int.from_bytes(counter[4:], "big")
    require(count >= 7, "pgp-incomplete")
    return points, count


def _piv(send, points):
    # The original ephemeral CA is unavailable. Check the lab leaf format and
    # exact key binding, without asserting trust, possession or current validity.
    cards.piv(send)
    key = cards.signing_key(send)
    require(all(packets.public(point) != key for point in points), "shared-piv-key")
    obj = cards.send(send, 0xCB, 0x3F, 0xFF, cards.TAG_9C)
    der = obj[8:-5]
    require(cards.encoded_cert(der) == obj, "piv-container")
    leaf = x509.load_der_x509_certificate(der)
    require(leaf.public_bytes(Encoding.DER) == der and leaf.public_key() == key
            and leaf.subject == certificates._name(False) and leaf.issuer == certificates._name(True)
            and leaf.signature_algorithm_oid == x509.SignatureAlgorithmOID.ECDSA_WITH_SHA256
            and leaf.not_valid_after_utc - leaf.not_valid_before_utc == timedelta(days=1, minutes=5)
            and len(leaf.extensions) == 4, "piv-leaf")
    require(all(v > 0 and v.bit_length() <= 256 for v in decode_dss_signature(leaf.signature)),
            "piv-signature-encoding")
    # Only the last extension depends on the missing CA key.
    for value, critical in certificates._profile(key, key, False)[:-1]:
        ext = leaf.extensions.get_extension_for_oid(value.oid)
        require(ext.critical == critical and ext.value == value, "piv-extension")
    authority = leaf.extensions.get_extension_for_class(x509.AuthorityKeyIdentifier)
    require(not authority.critical and len(authority.value.key_identifier) == 20
            and authority.value.authority_cert_issuer is None
            and authority.value.authority_cert_serial_number is None, "piv-authority")


def _cards(exchange, check, digest):
    def send(command):
        require(command in _READS or (len(command) == 5 and command[:4] == b"\0\xc0\0\0"),
                "unexpected-apdu")
        check()
        data, status = exchange(command)
        check()
        # Bind every validated public field including CHUID, 9C, counter, touch,
        # retry budgets and OATH handle. Never expose the transcript.
        digest.update(packets.sized(command) + packets.sized(data) + status.to_bytes(2, "big"))
        return data, status

    points, count = _openpgp(send)
    _piv(send, points)
    otp = applet.Applet(send)
    otp.select()
    require(applet.valid_handle(otp.handle) and otp.inventory() == {}, "oath-profile")
    return count


def observe(board, cancelled, *, parent="/tmp"):
    """Call once in the isolated child. The digest stays private to the supervisor."""
    try:
        require(type(board) is Binding and resource.getrlimit(resource.RLIMIT_CORE)[0] == 0,
                "unexpected-worker")

        def check():
            require(cancelled() is False, "cancelled")
            board.check()
            require(cancelled() is False, "cancelled")

        check()
        digest = sha256(b"combined-overview-v1\0")
        with service.private_service(parent=parent) as connect:
            check()
            with connect(board) as (raw, _):
                check()
                with raw() as exchange:
                    count = _cards(exchange, check, digest)

        # Close PC/SC before HID INIT. _open verifies exact GetInfo and all
        # eight retries without requesting a PIN or enumerating credentials.
        def path():
            check()
            require(service.pc._host_is_idle(), "host-active")
            hid = board.guard()
            require(cancelled() is False, "cancelled")
            return hid

        node = fido._binding(path)

        def guard():
            require(fido._binding(path) == node, "hid-replaced")

        with fido._open(node, guard, True, 1) as ctap:
            # Enforce consistency between Ctap2's typed initial response
            # and the subsequent strict raw GetInfo profile in _open.
            info = cbor.encode(dict(ctap.info))
            expected = Info.from_dict(fido._expected_info(True, 1))
            require(info == cbor.encode(dict(expected)), "fido-profile")
            digest.update(packets.sized(info))
        guard()
        # Only this exact fully validated retry and policy profile is supported.
        digest.update(bytes([3, 3, 3, 8, 0, 0, 0]))
        return dict(pgp_count=count, user_tries=3, admin_tries=3, piv_tries=3, fido_tries=8,
                    touch=[False, False, False], peer_digest=digest.hexdigest())
    except Exception:
        # Even parsing errors may contain device bytes, paths or private names.
        pass
    raise Stop("combined-overview-unavailable")
