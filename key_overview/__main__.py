"""Read-only desktop overview of one designated ESP32-S3."""

import argparse
import sys

from PySide6.QtWidgets import QApplication

from .window import Overview


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", required=True, help="confirmed native USB port path")
    args = parser.parse_args()
    app = QApplication(["Hardware Keys"])
    window = Overview(args.port)
    window.show()
    return app.exec()


if __name__ == "__main__":
    sys.exit(main())
