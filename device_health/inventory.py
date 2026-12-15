"""Only fixed algorithm labels, slot occupancy and retry counts may leave this module."""

import re

from acceptance.checks import HEX
from usb_checks import require


ROLES = ("sign", "decrypt", "authenticate")
CREDENTIALS = ("user", "reset", "admin")
ALGORITHMS = {
    ("1", "2048"): "RSA 2048", ("1", "3072"): "RSA 3072", ("1", "4096"): "RSA 4096",
    ("22", "ed25519"): "Ed25519", ("18", "cv25519"): "X25519",
    ("19", "nistp256"): "ECDSA P-256", ("18", "nistp256"): "ECDH P-256",
}


def inventory(status):
    """Parse GnuPG --with-colons --card-status. An absent record is not an empty slot."""
    lines = status.split(b"\n")

    def records(tag):
        rows = [line for line in lines if line.startswith(tag + b":")]
        require(all(row.endswith(b":") and row.count(b":") == 4 for row in rows),
                "invalid_card_details")
        return [row.split(b":")[1:-1] for row in rows]

    retries, fingerprints = records(b"pinretry"), records(b"fpr")
    require(len(retries) == len(fingerprints) == 1, "missing_or_duplicate_record")
    require(all(re.fullmatch(rb"[0-9]{1,3}", n) and int(n) <= 255 for n in retries[0]),
            "invalid_counter")
    labels = {}
    for number, algo, size in records(b"keyattr"):
        require(number in (b"1", b"2", b"3") and number not in labels, "invalid_slot")
        labels[number] = ALGORITHMS.get((algo.decode("ascii"), size.decode("ascii")), "Present")

    slots = {}
    for i, (role, value) in enumerate(zip(ROLES, fingerprints[0]), 1):
        if not value:
            slots[role] = None
        else:
            require(re.fullmatch(HEX, value.decode("ascii"))
                    and value not in (b"0" * 40, b"F" * 40), "invalid_slot")
            slots[role] = labels.get(str(i).encode(), "Present")
    return {"slots": slots, "retries": dict(zip(CREDENTIALS, map(int, retries[0])))}
