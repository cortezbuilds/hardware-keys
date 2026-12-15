import unittest

from prep.check import Blocked
from presence.policy import PROOFS, ROLES, validate


NEGATIVE = ("scd-timeout", "scd-timeout", "ssh-agent-refused")


def sample():
    return dict(initial="000", restored="000", full_retries=True, same_keys=True,
                local_pin_dialogs=False, runs=[
                    dict(readback=mode, pressed=press, counter_delta=int(not refused),
                         operations={name: dict(result=proof, ms=12010 if refused else 980)
                                     for name, proof in zip(ROLES, NEGATIVE if refused else PROOFS)})
                    for mode, press, refused in (("111", False, True), ("111", True, False),
                                                 ("000", False, False))])


class Policy(unittest.TestCase):
    def test_complete(self):
        self.assertEqual(validate(sample())["requests"], 9)

    def test_generic_refusals_and_host_prompts_never_suffice(self):
        for result, ms in (("host-timeout", 12000), ("scd-timeout", 75),
                           ("pin-error", 12200), ("scd-timeout", 30000)):
            record = sample()
            record["runs"][0]["operations"]["decrypt"].update(result=result, ms=ms)
            with self.assertRaises(Blocked):
                validate(record)
        record = sample()
        record["local_pin_dialogs"] = True
        with self.assertRaises(Blocked):
            validate(record)

    def test_require_readback_continuity_and_valid_proofs(self):
        for field, value in (("same_keys", False), ("restored", "100"), ("full_retries", False)):
            record = sample()
            record[field] = value
            with self.assertRaises(Blocked):
                validate(record)
        for field, value in (("counter_delta", 0), ("pressed", False), ("readback", "110"),
                             ("operations", {})):
            record = sample()
            record["runs"][1][field] = value
            with self.assertRaises(Blocked):
                validate(record)
        record = sample()
        record["runs"][2]["operations"]["authenticate"]["result"] = "unverified"
        with self.assertRaises(Blocked):
            validate(record)
