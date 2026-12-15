"""Report M1 device health as a single redacted JSON object."""

import argparse
import json
import sys

from . import report


class Parser(argparse.ArgumentParser):
    def error(self, message):
        # argparse normally repeats unrecognized input, which can be sensitive.
        print(json.dumps({"gate": "N02", "status": "blocked", "reason": "invalid_arguments"}))
        self.exit(2)


def main(argv=None):
    parser = Parser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--port", required=True, help="confirmed native USB port path")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--details", action="store_true",
                      help="include card key slots and remaining PIN retries")
    mode.add_argument("--raw-ccid", action="store_true",
                      help="test only USB and raw CCID with PC/SC stopped")
    result = report(**vars(parser.parse_args(argv)))
    print(json.dumps(result))
    return int(result["status"] != "pass")


if __name__ == "__main__":
    sys.exit(main())
