# SPDX-License-Identifier: GPL-3.0-only
from hashlib import sha256
import unittest

from . import layout as lab


class LayoutTest(unittest.TestCase):
    def test_padding_and_larger_application(self):
        images = [b"a", b"b", b"c" * 276928]
        expected = {}
        for (lo, hi), image in zip(lab.SLOTS, images, strict=True):
            self.assertLessEqual(hi, lab.PRESERVED)
            expected[lo] = image.ljust(hi - lo, b"\xff")
        lab.verify_images(lambda lo, n: expected[lo][:n], images)
        for start in expected:
            for index in (0, -1):
                def altered(lo, n):
                    saved = bytearray(expected[lo][:n])
                    if lo == start:
                        saved[index] ^= 1
                    return bytes(saved)
                with self.assertRaises(ValueError):
                    lab.verify_images(altered, images)

    def test_reserved_region(self):
        data = bytes(lab.MIB)
        reads = []

        def read(lo, n):
            reads.append((lo, n))
            return data

        self.assertEqual(lab.preserved_digest(read), sha256(data).digest())
        self.assertEqual(reads, [(0x200000, 0x100000)])
        for data in (data[:-1], b"\xff" * lab.MIB):
            with self.assertRaises(ValueError):
                lab.preserved_digest(read)

    def test_fresh_or_unbooted(self):
        marker = bytes(range(64))

        def read(lo, n):
            self.assertEqual((lo, n), (0x300000, 0x100000))
            return data

        for prefix in (b"", marker):
            blank = prefix.ljust(lab.MIB, b"\xff")
            data = blank
            lab.verify_space(read, prefix)
            for data in (blank[:-1], blank[:-1] + b"\0", bytes(lab.MIB)):
                with self.assertRaises(ValueError):
                    lab.verify_space(read, prefix)
        data = marker.ljust(lab.MIB, b"\xff")
        with self.assertRaises(ValueError):
            lab.verify_space(read)
