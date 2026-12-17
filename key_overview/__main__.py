# SPDX-License-Identifier: GPL-3.0-only
"""Hardware Keys overview and supervised setup for one designated ESP32-S3."""

import argparse
from pathlib import Path
import sys

from PySide6.QtWidgets import QApplication


def parse(argv=None):
    from device_profiles import COMBINED_LAB, OPENPGP

    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--profile", choices=(OPENPGP.firmware, COMBINED_LAB.firmware),
                        default=OPENPGP.firmware)
    parser.add_argument("--port", required=True, help="confirmed native USB port path")
    parser.add_argument("--serial", help="confirmed WCH /dev/ttyACM node for live comparison")
    parser.add_argument("--uart", help="combined lab serial bridge USB port path")
    parser.add_argument("--identity-file", type=Path, help="absolute path to the private ROM binding")
    args = parser.parse_args(argv)
    if args.profile == COMBINED_LAB.firmware:
        if not (args.serial and args.uart and args.identity_file):
            parser.error("combined lab requires --serial, --uart and --identity-file")
    elif args.uart is not None or args.identity_file is not None:
        parser.error("combined lab arguments require explicit --profile canokey-combined-lab")
    return args


def create_window(args):
    from device_profiles import COMBINED_LAB, OPENPGP

    if args.profile == OPENPGP.firmware and args.uart is None and args.identity_file is None:
        from .window import Overview

        return Overview(args.port, args.serial)
    if args.profile == COMBINED_LAB.firmware:
        from device_profiles.adapters.combined import Target
        from combined_lab.desktop import Session
        from .combined import CombinedOverview

        target = Target.load(args.port, args.uart, args.serial, args.identity_file)
        return CombinedOverview(Session(target))
    raise ValueError("unsupported desktop profile")


def main():
    if len(sys.argv) == 1:
        # A first launch has no approved target. Use the same offline exercise
        # as the installed client without enabling either source-only profile.
        from hardware_keys.desktop import launch
        return launch()
    args = parse()
    app = QApplication(["Hardware Keys"])
    try:
        window = create_window(args)
    except Exception:
        sys.exit("Unable to open the selected profile. Check the dependencies and private binding.")
    window.show()
    return app.exec()


if __name__ == "__main__":
    sys.exit(main())
