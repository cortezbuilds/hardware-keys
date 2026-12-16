# SPDX-License-Identifier: GPL-3.0-only
"""Synthetic release bundles. No loader, port, device, file input or signing token."""
from dataclasses import replace
import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from hardening_lab.model import (
    CAPACITY, DOMAIN, HEADER, PAGE, PROFILE, SECTOR, SLOTS,
    Bundle, Intent, Platform, Refused, Seal, State, advance, digest, install, resume, verify,
)


def sample(tag, pages=5):
    return tag * (pages * PAGE + SECTOR)


def issue(key, sequence, epoch, image, target=PROFILE, domain=DOMAIN):
    message = HEADER.pack(domain, target, sequence, epoch, len(image), digest(image))
    return Bundle(message + key.sign(message), image)


def intent(platform, state, candidate):
    return Intent(platform.session, state.witness, digest(candidate.manifest))


class UpdateTests(unittest.TestCase):
    def setUp(self):
        self.key = Ed25519PrivateKey.generate()
        self.old = issue(self.key, 17, 2, sample(b"a"))
        self.next = issue(self.key, 18, 3, sample(b"b"))
        self.same = issue(self.key, 18, 2, sample(b"c"))
        self.gate = Platform(
            release_key=self.key.public_key(), session=b"paired-session", paired=True, online=True,
            secure_boot=True, encrypted=True, debug_closed=True, download_closed=True,
            verified=frozenset((digest(b.image), e) for b, e in
                               [(self.old, 2), (self.next, 3), (self.same, 2)]))
        seal = Seal(0, digest(self.old.manifest), digest(b"synthetic volume"))
        self.initial = State((self.old, None), b"synthetic volume", seal, 2)

    def stages(self, update=None, *, state=None, platform=None, **changes):
        update = self.next if update is None else update
        state = self.initial if state is None else state
        platform = self.gate if platform is None else platform
        options = dict(intent=intent(platform, state, update), healthy=True)
        return install(platform, state, update, **(options | changes))

    def test_signed_metadata_strict_length_and_signature(self):
        raw = self.next.manifest
        for manifest in (raw[:-1], raw + b"\x00", *(raw[:i] + bytes([byte ^ 1]) + raw[i+1:]
                                                  for i, byte in enumerate(raw))):
            with self.assertRaises(Refused):
                next(self.stages(replace(self.next, manifest=manifest)))

    def test_wrong_trust_key_and_resigned_wrong_profile(self):
        for candidate in (
            issue(Ed25519PrivateKey.generate(), 18, 3, self.next.image),
            issue(self.key, 18, 3, self.next.image, target=digest(b"another layout")),
            issue(self.key, 18, 3, self.next.image, domain=b"HK36LAB2"),
            issue(self.key, 18, 3, sample(b"d")),  # No independent image verification.
            issue(self.key, 18, 2, self.next.image),  # Embedded epoch disagrees.
        ):
            with self.assertRaises(Refused):
                next(self.stages(candidate))

    def test_protection_and_binding_are_required(self):
        for field in ("paired", "secure_boot", "encrypted", "debug_closed",
                      "download_closed", "online"):
            gate = replace(self.gate, **{field: False})
            with self.assertRaises(Refused):
                next(self.stages(platform=gate))
            with self.assertRaises(Refused):
                resume(gate, self.initial)
        permit = intent(self.gate, self.initial, self.next)
        for changed in (replace(permit, session=b"prior"), replace(permit, target=b""),
                        replace(permit, before=replace(permit.before, slot=1)), None):
            with self.assertRaisesRegex(Refused, "intent"):
                next(self.stages(intent=changed))

    def test_malformed_evidence_and_unpaired_floor_approval(self):
        _, saved = list(self.stages())[-1]
        for gate in (replace(self.gate, session=b""), replace(self.gate, secure_boot="unknown"),
                     replace(self.gate, debug_closed=1)):
            with self.assertRaises(Refused):
                resume(gate, self.initial)
            with self.assertRaises(Refused):
                advance(gate, saved, (gate.session, saved.witness, 3))
        for bad in (replace(self.initial, store=None), replace(self.initial, floor=True),
                    replace(self.initial, witness=replace(self.initial.witness, slot=False)),
                    replace(self.initial, witness=replace(self.initial.witness, slot=0.0))):
            with self.assertRaises(Refused):
                resume(self.gate, bad)

    def test_failed_attempt_cannot_reuse_permission_in_new_session(self):
        original = intent(self.gate, self.initial, self.next)
        with self.assertRaisesRegex(Refused, "trial failed"):
            for _, saved in self.stages(healthy=False):
                pass
        fresh = replace(self.gate, session=b"new binding")
        self.assertEqual(resume(fresh, saved), 17)
        with self.assertRaisesRegex(Refused, "intent"):
            next(self.stages(platform=fresh, state=saved, intent=original))

    def test_release_sequence_and_epoch_are_independent(self):
        for sequence, epoch in ((0, 2), (16, 2), (17, 2), (18, 1), (18, 4), (19, 17)):
            candidate = issue(self.key, sequence, epoch, self.next.image)
            gate = replace(self.gate, verified=self.gate.verified | {(digest(candidate.image), epoch)})
            with self.assertRaises(Refused):
                next(self.stages(candidate, platform=gate))

    def test_signed_size_and_region(self):
        self.assertEqual(SLOTS[0] + CAPACITY, SLOTS[1])
        self.assertEqual(SLOTS[1] + CAPACITY, 0x200000)
        for blob in (b"", sample(b"a", 0), sample(b"a", 15), sample(b"a")[:-1]):
            with self.assertRaisesRegex(Refused, "size"):
                next(self.stages(issue(self.key, 18, 3, blob)))
        blob = sample(b"z", 14)
        gate = replace(self.gate, verified=self.gate.verified | {(digest(blob), 3)})
        verify(gate, issue(self.key, 18, 3, blob))

    def test_restart_after_every_sector_and_transition(self):
        for update in (self.same, self.next):
            labels = []
            for label, saved in self.stages(update):
                labels.append(label)
                self.assertEqual(saved.store, self.initial.store)
                self.assertEqual(saved.slots[0], self.old)
                if label != "confirmed":
                    self.assertEqual(resume(self.gate, saved), 17)
                elif update is self.same:
                    self.assertEqual(resume(self.gate, saved), 18)
                else:
                    with self.assertRaisesRegex(Refused, "floor pending"):
                        resume(self.gate, saved)
            self.assertEqual(labels, ["erased"] + ["writing"] * 81 + ["new", "pending", "confirmed"])

    def test_unhealthy_trial_and_damaged_readback_do_not_publish(self):
        for kwargs in ({"healthy": False}, {"healthy": None},
                       {"readback": lambda data: data[:-1]},
                       {"readback": lambda data: data[:-1] + b"!"}):
            labels = []
            with self.assertRaises(Refused):
                for label, saved in self.stages(**kwargs):
                    labels.append(label)
                    self.assertEqual(resume(self.gate, saved), 17)
            self.assertNotIn("confirmed", labels)
            if "readback" in kwargs:
                self.assertNotIn("new", labels)

    def test_floor_pending_needs_separate_approval_and_never_rewinds(self):
        _, saved = list(self.stages())[-1]
        permit = (self.gate.session, saved.witness, 3)
        for bad in (None, (b"other", saved.witness, 3), (self.gate.session, saved.witness, 4)):
            with self.assertRaises(Refused):
                advance(self.gate, saved, bad)
        done = advance(self.gate, saved, permit)
        self.assertEqual(resume(self.gate, done), 18)
        with self.assertRaises(Refused):
            advance(self.gate, done, permit)
        with self.assertRaises(Refused):
            resume(self.gate, replace(self.initial, floor=done.floor))

    def test_same_epoch_snapshot_and_credential_replay(self):
        _, accepted = list(self.stages(self.same))[-1]
        for damaged in (replace(accepted, slots=self.initial.slots),
                        replace(accepted, slots=(self.old, self.old)),
                        replace(accepted, store=b"earlier credentials"),
                        replace(accepted, witness=None)):
            with self.assertRaises(Refused):
                resume(self.gate, damaged)
        # Negative control. A replayable witness would also restore the old release.
        self.assertEqual(resume(self.gate, self.initial), 17)
        with self.assertRaises(Refused):
            next(self.stages(self.same, state=accepted))

    def test_return_to_first_bank_and_changed_trust(self):
        _, current = list(self.stages(self.same))[-1]
        newer = issue(self.key, 19, 3, self.next.image)
        _, changed = list(self.stages(newer, state=current))[-1]
        self.assertEqual(changed.witness.slot, 0)
        self.assertEqual(changed.slots[1], self.same)
        with self.assertRaises(Refused):
            resume(replace(self.gate, verified=frozenset()), current)


if __name__ == "__main__":
    unittest.main()
