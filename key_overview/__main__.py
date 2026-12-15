"""Hardware Keys overview and supervised setup for one designated ESP32-S3."""

import argparse
import sys

from PySide6.QtWidgets import QApplication

from .window import Overview


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", required=True, help="confirmed native USB port path")
    parser.add_argument("--serial", help="confirmed WCH /dev/ttyACM node for live comparison only")
    args = parser.parse_args()
    app = QApplication(["Hardware Keys"])
    window = Overview(args.port, args.serial)
    window.show()
    return app.exec()


if __name__ == "__main__":
    sys.exit(main())
