"""Parse machine interfaces; never copy device or tool output into evidence."""

import hashlib
import re

from device_profiles import OPENPGP

from .isolation import Stop, require

EMPTY = ("", "", "")
HEX = r"[0-9A-F]{40}"


def one(lines, tag):
    matches = [line.split(":")[1:-1] for line in lines if line.startswith(tag + ":")
               and line.endswith(":")]
    require(len(matches) == 1, "invalid-card-record")
    return matches[0]


def card(raw, reader, expected):
    lines = raw.decode("utf-8").splitlines()
    # GnuPG emits the reader, AID and application together on one line.
    headers = [line for line in lines if line.startswith("Reader:")]
    require(len(headers) == 1 and len([s for s in lines if "AID:" in s]) == 1,
            "ambiguous-card")
    match = re.fullmatch(r"Reader:" + re.escape(reader)
                         + r":AID:(" + OPENPGP.adapter.aid_pattern + r"):openpgp-card:",
                         headers[0])
    require(match and hashlib.sha256(match[1].encode()).hexdigest() == expected,
            "wrong-card")
    require(one(lines, "pinretry") == ["3", "0", "3"], "unexpected-retries")
    fprs = tuple(one(lines, "fpr"))
    require(fprs == EMPTY or (len(fprs) == len(set(fprs)) == 3 and
            all(re.fullmatch(HEX, f) and f not in {"0" * 40, "F" * 40} for f in fprs)),
            "unexpected-key-slots")
    if fprs == EMPTY:
        require(one(lines, "sigcount") == ["0", "", ""]
                and one(lines, "grp") == ["0" * 40] * 3, "nonempty-card")
    return match[1], fprs


def key_inventory(raw, aid, fprs, disk_keys):
    # GnuPG DETAILS: field 15 is the card serial on token-backed sec/ssb records.
    slots, grips = {}, set()
    slot = None
    for line in raw.decode().splitlines():
        fields = line.split(":")
        if fields[0] in ("sec", "ssb"):
            require(len(fields) > 14 and fields[14] == aid and slot is None
                    and fields[1] not in ("e", "r", "d", "i"), "non-card-key")
            slot = fields
        elif fields[0] == "fpr":
            require(slot and len(fields) > 9 and fields[9] in fprs and fields[9] not in slots,
                    "wrong-fingerprint")
            index = fprs.index(fields[9])
            require(slot[0] == ("sec", "ssb", "ssb")[index] and "sea"[index] in slot[11],
                    "wrong-key-role")
            # Whitelist the public algorithm labels included in evidence.
            algorithms = {"1": "RSA", "18": "ECDH", "19": "ECDSA", "22": "EdDSA"}
            require(slot[3] in algorithms and slot[2] in
                    ("255", "256", "384", "521", "2048", "3072", "4096"), "unknown-algorithm")
            slots[fields[9]] = algorithms[slot[3]] + "-" + slot[2]
            slot = None
        elif fields[0] == "grp":
            require(len(fields) > 9 and re.fullmatch(HEX, fields[9]), "invalid-grip")
            grips.add(fields[9] + ".key")
    require(slot is None and len(slots) == len(grips) == 3 and grips == disk_keys,
            "unexpected-private-key-files")
    return [slots[f] for f in fprs]


def statuses(raw, tag):
    prefix = b"[GNUPG:] " + tag.encode() + b" "
    return [line[len(prefix):].split()[0] for line in raw.splitlines() if
            line.startswith(prefix) and line[len(prefix):].strip()]


def prove_rejection(result, tag):
    # A timeout, malformed fixture or missing program cannot establish card dependence.
    errors = re.findall(rb"(?m)^\[GNUPG:\] (?:ERROR|FAILURE) \S+ (\d+)", result.stderr)
    no_card = (any(int(code) & 0xFFFF in (17, 110, 112) for code in errors)
               or any(n in (b"4", b"5") for n in statuses(result.stderr, "CARDCTRL"))
               or bool(statuses(result.stderr, "NO_SECKEY")))
    require(result.returncode in (1, 2) and not result.stdout and no_card
            and b"[GNUPG:] " + tag.encode() not in result.stderr, "inconclusive-removal")


def refused_insertion(result, signer):
    """Match only the GnuPG 2.5.24 signing path with insertion prompts disabled."""
    expected = ["--pinentry-mode", "error", "--local-user", signer + "!",
                "--detach-sign", "--output", "-"]
    if result.returncode != 2 or result.stdout or result.args[-len(expected):] != expected:
        return False
    records = [line.split() for line in result.stderr.splitlines() if line.startswith(b"[GNUPG:]")]
    if len(records) != 3:
        return False
    key, begin, failure = records
    return (key[1:3] == [b"KEY_CONSIDERED", signer.encode()] and begin[1:2] == [b"BEGIN_SIGNING"]
            and len(failure) == 4 and failure[1:3] == [b"FAILURE", b"sign"]
            and re.fullmatch(rb"[0-9]{1,10}", failure[3]) is not None
            and int(failure[3]) & 0xFFFF == 85)


def generation_reply(line, used):
    # Only non-secret prompts. Never answer a replace-key or hidden-input request.
    replies = {
        b"GET_LINE cardedit.genkeys.backup_enc": b"n",
        b"GET_LINE keygen.valid": b"1d",
        b"GET_LINE keygen.name": b"Hardware Keys Lab",
        b"GET_LINE keygen.email": b"lab@example.invalid",
        b"GET_LINE keygen.comment": b"",
        b"GET_LINE keygen.userid.cmd": b"O",
    }
    if line.startswith(b"[GNUPG:] GET_"):
        token = line.removeprefix(b"[GNUPG:] ").strip()
        require(token in replies and token not in used, "unexpected-generation-prompt")
        used.add(token)
        return replies[token] + b"\n"
    if line.startswith((b"[GNUPG:] SC_OP_FAILURE", b"[GNUPG:] FAILURE",
                        b"[GNUPG:] ERROR", b"[GNUPG:] BAD_PASSPHRASE")):
        raise Stop("generation-failed")
    return None
