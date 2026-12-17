# SPDX-License-Identifier: GPL-3.0-only
"""Try signature verification locally without connecting a device."""

import argparse
import sys

from . import __version__, verification


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--version", action="version", version=f"Hardware Keys {__version__}")
    parser.add_argument("--check-sample", action="store_true",
                        help="check the original and edited messages without starting Qt")
    args = parser.parse_args(argv)
    if args.check_sample:
        original = verification.matches_sample(verification.ORIGINAL)
        edited = verification.matches_sample(verification.EDITED)
        if not original or edited:
            print("Offline Ed25519 self-test failed.", file=sys.stderr)
            return 1
        print("Offline Ed25519 sample passed. Original accepted, edited message rejected.")
        return 0

    from .desktop import launch
    return launch()


if __name__ == "__main__":
    sys.exit(main())
