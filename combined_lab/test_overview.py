# SPDX-License-Identifier: GPL-3.0-only
"""In-memory public profiles and private transport doubles. No devices or agents."""

from contextlib import contextmanager, nullcontext
import unittest
from unittest.mock import Mock, patch

from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from fido2.ctap2.base import Info

from acceptance.isolation import Stop
from oath_lab import applet
from piv_lab import certificates
from . import cards, fido, overview, packets


def point(key):
    return key.public_bytes(Encoding.X962, PublicFormat.UncompressedPoint)


class Snapshot(unittest.TestCase):
    def setUp(self):
        # Synthetic public peers and a disposable software issuer for DER tests.
        keys = [ec.generate_private_key(ec.SECP256R1()).public_key() for _ in range(4)]
        self.points = tuple(map(point, keys))
        dated = packets.key_packets(self.points[:3], 1234)
        self.profile = cards.HEADER + b"".join(packets.fingerprints(dated))
        self.profile += b"\xc6\x3c" + bytes(60) + b"\xcd\x0c" + packets.u32(1234) * 3
        self.profile += bytes.fromhex("de06010102010301d6020020d7020020d8020020")
        self.chuid = b"\x53\x3b" + bytes(27) + b"\x34\x10" + bytes(range(16)) + bytes(14)
        _, self.leaf = certificates.generate(keys[3])
        self.handle = bytes(range(8))
        self.count = 13
        self.replies = {
            applet._SELECT: applet._VERSION + self.handle, applet._LIST: b"",
            bytes.fromhex("00a4040006") + cards.PGP + b"\0": b"",
            bytes.fromhex("00ca004f00"): cards.PGP + b"\3\4" + bytes(8),
            bytes.fromhex("00ca006e00"): self.profile,
            bytes.fromhex("00ca007a00"): b"\x7a\5\x93\3" + self.count.to_bytes(3, "big"),
            bytes.fromhex("00a404000b") + cards.PIV + b"\0": cards.SELECTED,
            bytes.fromhex("00f7008000"): bytes.fromhex("0101ff05010106020303"),
            bytes.fromhex("00f7008100"): bytes.fromhex("0101ff05010106020303"),
            bytes.fromhex("00f7009b00"): bytes.fromhex("01010a02020001050101"),
            bytes.fromhex("00f7009c00"): bytes.fromhex("0101110202030103010104438641") + self.points[3],
            bytes.fromhex("00cb3fff055c035fc10200"): self.chuid,
            bytes.fromhex("00cb3fff055c035fc10a00"): cards.encoded_cert(self.leaf),
        }
        for role, public in zip(cards.ROLES, self.points[:3], strict=True):
            cmd = bytes([0, 0x47, 0x81, 0, 2, role, 0, 0])
            self.replies[cmd] = bytes.fromhex("7f49438641") + public

        self.ctap = Mock()
        self.fields = {
            1: ["FIDO_2_0", "FIDO_2_1"], 2: ["credProtect"], 3: bytes(16),
            4: dict(rk=True, alwaysUv=False, credMgmt=True, clientPin=True,
                    pinUvAuthToken=True, makeCredUvNotRqd=True),
            5: 1308, 6: [1, 2], 7: 16, 8: 70, 9: ["usb"], 10: [{"type": "public-key", "alg": -7}],
            13: 4, 14: 0, 20: 1, 22: ["packed"], 29: 63,
        }
        self.ctap.info = Info.from_dict(self.fields)
        self.ctap.send_cbor.return_value = self.fields
        self.ctap.client_pin.return_value = {fido.ClientPin.RESULT.PIN_RETRIES: 8}
        self.board = object.__new__(overview.Binding)
        self.enterContext(patch.object(overview.Binding, "check"))
        self.enterContext(patch.object(overview.Binding, "guard", return_value="hid"))
        self.limits = self.enterContext(patch.object(overview.resource, "getrlimit", return_value=(0, 0)))
        self.private = self.enterContext(patch.object(overview.service, "private_service",
                                                      side_effect=self.private_service))
        self.idle = self.enterContext(patch.object(overview.service.pc, "_host_is_idle", return_value=True))
        self.bind = self.enterContext(patch.object(fido, "_binding", side_effect=lambda path: path()))
        self.hid = self.enterContext(patch.object(fido, "_open", side_effect=self.open_hid))
        self.tx = Mock(side_effect=self.transmit)
        self.tail = b""
        self.active = False

    def transmit(self, command):
        if self.tail:
            self.assertEqual(command, b"\0\xc0\0\0" + bytes([min(256, len(self.tail)) % 256]))
            data = self.tail
        else:
            data = self.replies[command]
        self.tail = data[256:]
        if self.tail:
            return data[:256], 0x6100 + min(len(self.tail), 256) % 256
        return data, 0x9000

    @contextmanager
    def private_service(self, *, parent):
        def connect(board):
            self.assertIs(board, self.board)
            return nullcontext((lambda: nullcontext(self.tx), None))

        self.active = True
        try:
            yield connect
        finally:
            self.active = False
            self.tail = b""

    @contextmanager
    def open_hid(self, node, guard, configured, remaining):
        self.assertFalse(self.active)
        self.assertEqual(node, "hid")
        guard()
        fido._info(self.ctap, configured, remaining)
        yield self.ctap
        guard()

    def observe(self):
        return overview.observe(self.board, lambda: False)

    def test_strict_read_only_snapshot_and_stability(self):
        result = self.observe()
        self.assertEqual({call.args[0] for call in self.tx.call_args_list if call.args[0][1] != 0xc0},
                         set(self.replies))
        self.ctap.send_cbor.assert_called_once_with(fido.Ctap2.CMD.GET_INFO)
        self.ctap.client_pin.assert_called_once_with(2, fido.ClientPin.CMD.GET_PIN_RETRIES)
        self.assertEqual(result, self.observe())
        self.assertRegex(result.pop("peer_digest"), "^[0-9a-f]{64}$")
        self.assertEqual(result, dict(pgp_count=13, user_tries=3, admin_tries=3, piv_tries=3,
                                      fido_tries=8, touch=[False, False, False]))

    def test_digest_binds_counter_oath_and_piv_identity(self):
        digests = {self.observe()["peer_digest"]}
        for count in (7, 10, 0xffffff):
            self.replies[bytes.fromhex("00ca007a00")] = b"\x7a\5\x93\3" + count.to_bytes(3, "big")
            result = self.observe()
            self.assertEqual(result["pgp_count"], count)
            digests.add(result["peer_digest"])
        self.replies[applet._SELECT] = applet._VERSION + self.handle[::-1]
        digests.add(self.observe()["peer_digest"])
        self.replies[bytes.fromhex("00cb3fff055c035fc10200")] = self.chuid[:31] + b"\x10" + self.chuid[32:]
        digests.add(self.observe()["peer_digest"])
        self.assertEqual(len(digests), 6)

    def test_host_gate_cancellation_and_drift(self):
        self.limits.return_value = (1, 1)
        with self.assertRaises(Stop):
            self.observe()
        self.limits.return_value = (0, 0)
        with self.assertRaises(Stop):
            overview.observe(object(), lambda: False)
        self.private.assert_not_called()
        with self.assertRaises(Stop):
            overview.observe(self.board, lambda: self.tx.call_count >= 2)
        self.assertEqual(self.tx.call_count, 2)
        self.assertFalse(self.active)
        self.hid.assert_not_called()
        self.bind.side_effect = ("hid", "replacement")
        with self.assertRaises(Stop):
            self.observe()
        self.ctap.send_cbor.assert_not_called()

    def test_changed_profiles_stop_before_hid(self):
        def changed(offset):
            a = bytearray(self.profile)
            a[offset] ^= 1
            return bytes(a)

        bad = [(bytes.fromhex("00ca006e00"), changed(i)) for i in
               (len(cards.HEADER) - 5, len(cards.HEADER), -24, -13, -10, -6, -2)]
        bad += [(bytes.fromhex("00ca007a00"), b"\x7a\5\x93\3\0\0\6"),
                (bytes.fromhex("0047810002b60000"), bytes.fromhex("7f49438641") + self.points[2]),
                (bytes.fromhex("00f7008000"), bytes.fromhex("0101ff05010106020203")),
                (bytes.fromhex("00f7009c00"), bytes.fromhex("0101110202030103010104438641") + self.points[0]),
                (bytes.fromhex("00cb3fff055c035fc10a00"), cards.encoded_cert(self.leaf)[:-1]),
                (applet._SELECT, applet._VERSION + bytes(8)),
                (applet._LIST, b"\x72\x09\x11LAB-HOTP")]
        for command, data in bad:
            with patch.dict(self.replies, {command: data}), self.assertRaises(Stop):
                self.observe()
        self.hid.assert_not_called()

    def test_inconsistent_initial_fido_profile_is_rejected(self):
        self.ctap.info = Info.from_dict(self.fields | {5: 1200})
        with self.assertRaises(Stop):
            self.observe()

    def test_fido_settings_retry_and_cancellation(self):
        for key, value in ((4, self.fields[4] | {"clientPin": False}), (20, 0)):
            with patch.dict(self.fields, {key: value}), self.assertRaises(Stop):
                self.observe()
        self.ctap.client_pin.return_value = {fido.ClientPin.RESULT.PIN_RETRIES: 7}
        with self.assertRaises(Stop):
            self.observe()
        self.ctap.client_pin.return_value = {fido.ClientPin.RESULT.PIN_RETRIES: 8}
        calls = self.ctap.client_pin.call_count
        with self.assertRaises(Stop):
            overview.observe(self.board, lambda: self.ctap.client_pin.call_count > calls)

    def test_untrusted_diagnostic_is_discarded(self):
        self.tx.side_effect = RuntimeError("private diagnostic")
        with self.assertRaisesRegex(Stop, "^combined-overview-unavailable$") as caught:
            self.observe()
        self.assertIsNone(caught.exception.__context__)
        self.tx.assert_called_once()
        self.assertFalse(self.active)

    def test_block_changes_even_if_a_helper_requests_them(self):
        for command in ("0020008100", "0047800002b60000", "00da00d602012000", "00a2000100"):
            with patch.object(cards, "pgp", side_effect=lambda send: send(bytes.fromhex(command))):
                with self.assertRaises(Stop):
                    self.observe()
        self.tx.assert_not_called()
