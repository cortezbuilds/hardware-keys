"""Check the evidence from the supervised N05 OpenPGP lab run offline."""

import json
from pathlib import Path
import sys

from prep.check import read_json, require

ROLES = ("sign", "decrypt", "authenticate")
PROOFS = ("validsig-and-tamper", "matched-320-bytes", "ssh-verified")


def validate(record):
    require(record.keys() == {"initial", "restored", "same_keys", "full_retries",
                              "local_pin_dialogs", "runs"}, "unexpected record")
    require(record["initial"] == record["restored"] == "000", "policy not restored")
    require(record["same_keys"] is True and record["full_retries"] is True and
            record["local_pin_dialogs"] is False, "unconfirmed isolation")
    runs = record["runs"]
    require(isinstance(runs, list) and len(runs) == 3, "missing run")
    for run, mode, pressed in zip(runs, ("111", "111", "000"), (False, True, False)):
        require(run.keys() == {"readback", "pressed", "counter_delta", "operations"} and
                run["readback"] == mode and run["pressed"] is pressed, "wrong policy or action")
        refused = mode == "111" and not pressed
        count = run["counter_delta"]
        require(type(count) is int and count == (0 if refused else 1), "wrong counter")
        ops = run["operations"]
        require(ops.keys() == set(ROLES), "incomplete coverage")
        for role, proof in zip(ROLES, PROOFS):
            row = ops[role]
            require(row.keys() == {"result", "ms"} and type(row["ms"]) is int,
                    "invalid evidence")
            if refused:
                # A host deadline, PIN failure, disconnect or error alone never qualifies.
                expected = "ssh-agent-refused" if role == "authenticate" else "scd-timeout"
                require(row["result"] == expected and 11600 <= row["ms"] <= 18500,
                        "unconfirmed rejection")
            else:
                require(row["result"] == proof and 0 < row["ms"] < 12000,
                        "unconfirmed operation")
    return {"roles": 3, "requests": 9, "restored": True}


if __name__ == "__main__":
    try:
        evidence = validate(read_json(Path(sys.argv[1])))
    except Exception:
        sys.exit("N05 incomplete or invalid evidence")
    print(json.dumps({"gate": "N05", "mode": "lead_record", "status": "pass",
                      "evidence": evidence}))
