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


def main(action, root, *, pinentry_qt=False, step=False):
    gate = "M17"
    details = {}
    try:
        isolation.require(action == "run" or not (pinentry_qt or step), "run-options-only")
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
                session = Session(root, Path(work), pinentry_qt=pinentry_qt, step=step)
                try:
                    emit(gate, "pass", **session.pins())
                    gate = "M11"
                    emit(gate, "pass", **session.provision())
                    for gate, check in (("M12", session.signature), ("M13", session.decrypt),
                                        ("M14", session.challenge)):
                        session.ready(f"Run {gate} on the disposable card.")
                        session.inspect()
                        emit(gate, "pass", **check())
                    gate = "M15"
                    emit(gate, "pass", **session.cycle(cold=False))
                    gate = "M16"
                    emit(gate, "pass", **session.cycle(cold=True))
                except (Exception, KeyboardInterrupt):
                    # A second failure during cleanup must not hide the first gate failure.
                    if gate == "M10" and isinstance(getattr(session, "pin_step", None), str):
                        details["phase"] = session.pin_step
                    try:
                        isolation.stop_agent(session.home, session.env)
                    except isolation.Stop as cleanup:
                        details["cleanup_error"] = str(cleanup)
                    except (Exception, KeyboardInterrupt):
                        details["cleanup_error"] = "agent-shutdown-failed"
                    raise
                else:
                    gate = "M17"
                    isolation.stop_agent(session.home, session.env)
        return 0
    except isolation.Stop as error:
        emit(gate, "fail", reason=str(error), **details)
    except (Exception, KeyboardInterrupt):
        # Even exception messages can contain reader names and card identifiers.
        emit(gate, "blocked", reason="local-command-or-middleware", **details)
    return 1


if __name__ == "__main__":
    os.umask(0o077)
    signal.signal(signal.SIGALRM, timeout)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("begin", "run", "finish"))
    parser.add_argument("root", type=Path)
    parser.add_argument("--pinentry-qt", action="store_true",
                        help="run only, use the fixed /usr/bin/pinentry-qt in the lab")
    parser.add_argument("--step", action="store_true",
                        help="run only, wait for terminal Enter before interactive steps")
    sys.exit(main(**vars(parser.parse_args())))
