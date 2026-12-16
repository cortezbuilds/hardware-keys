# SPDX-License-Identifier: MPL-2.0
"""Negative fixtures for the experimental object reader. No compiler or device."""
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent / "pq"))
import xtensa


class ObjectChecks(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.sym = self.root / "piv_dsa.nm"
        self.symbols = """         U calloc
         U free
00000000 000019f0 b stream_cache
00000000 00000038 W ml_dsa_65_sign_seed_mu_streaming
00000000 0000003e W ml_dsa_65_keygen
00000000 00000020 W ml_dsa_65_sign_streaming_abort
"""
        (self.root / "piv_dsa.size").write_text("header\n77 0 6640 6717 1a3d piv_dsa.o\n")
        self.sym.write_text(self.symbols)
        self.reloc = """Relocation section '.rela.text.A' contains 1 entry:
00000004 0000000b R_XTENSA_ASM_EXPAND 00000000 .text.B$isra$0 + 0
"""
        self.frames = [("A", 16, "static"), ("B.isra", 80, "static")]

    def test_selected_stream_requires_exact_root_cache_and_providers(self):
        self.assertEqual(xtensa.sizes(self.root, "piv_dsa"), [77, 0, 6640])
        for bad in (self.symbols.replace("_mu_", "_"), self.symbols.replace("19f0", "19ef"),
                    self.symbols.replace("U calloc", "T calloc"),
                    self.symbols + "00000000 00000004 W random_buffer\n"):
            self.sym.write_text(bad)
            with self.assertRaises(ValueError):
                xtensa.sizes(self.root, "piv_dsa")

    def test_size_row_cannot_name_another_object(self):
        (self.root / "piv_dsa.size").write_text("header\n77 0 6640 6717 1a3d stream.o\n")
        with self.assertRaisesRegex(ValueError, "bad size"):
            xtensa.sizes(self.root, "piv_dsa")

    def test_only_direct_call_relocation_counts(self):
        self.assertEqual(xtensa.frame_pair(self.reloc, self.frames, "A", "B$isra$0"), [16, 80])
        for bad in ("", self.reloc.replace("text.A", "text.A2"), self.reloc.replace("+ 0", "+ 1"),
                    self.reloc.replace("ASM_EXPAND", "32"), self.reloc.replace("$0", "$1")):
            with self.assertRaisesRegex(ValueError, "relocation"):
                xtensa.frame_pair(bad, self.frames, "A", "B$isra$0")

    def test_frames_must_be_unique_and_static(self):
        for bad in (self.frames[:1], self.frames * 2, self.frames[:1] + [("B.isra", 80, "dynamic")]):
            with self.assertRaisesRegex(ValueError, "frame"):
                xtensa.frame_pair(self.reloc, bad, "A", "B$isra$0")
