"""M17 baseline and cleanup, M10–16 guarded lab run."""

import argparse
import json
import os
from pathlib import Path
import signal
import sys
import tempfile

from . import isolation
from .session import Session


def emit(gate, status, **evidence):
    print(json.dumps({"gate": gate, "mode": "host" if gate == "M17" else "hardware",
                      "status": status, "evidence": evidence}), flush=True)


def timeout(*_):
    raise isolation.Stop("generation-timeout")


def main(action, root):
    gate = "M17"
    try:
        if action == "begin":
            isolation.begin(root)
            emit(gate, "pass", phase="baseline")
        elif action == "finish":
            isolation.finish(root)
            emit(gate, "pass", phase="cleanup", host_unchanged=True)
        else:
            isolation.require(isolation.validate(root) == isolation.current(), "host-state-changed")
            gate = "M10"
            with tempfile.TemporaryDirectory(dir=root) as work:
                session = Session(root, Path(work))
                try:
                    emit(gate, "pass", **session.pins())
                    gate = "M11"
                    emit(gate, "pass", **session.provision())
                    for gate, check in (("M12", session.signature), ("M13", session.decrypt),
                                        ("M14", session.challenge)):
                        session.inspect()
                        emit(gate, "pass", **check())
                    gate = "M15"
                    emit(gate, "pass", **session.cycle(cold=False))
                    gate = "M16"
                    emit(gate, "pass", **session.cycle(cold=True))
                finally:
                    isolation.stop_agent(session.home, session.env)
        return 0
    except isolation.Stop as error:
        emit(gate, "fail", reason=str(error))
    except (Exception, KeyboardInterrupt):
        # Even exception messages can contain reader names and card identifiers.
        emit(gate, "blocked", reason="local-command-or-middleware")
    return 1


if __name__ == "__main__":
    os.umask(0o077)
    signal.signal(signal.SIGALRM, timeout)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("begin", "run", "finish"))
    parser.add_argument("root", type=Path)
    sys.exit(main(**vars(parser.parse_args())))
