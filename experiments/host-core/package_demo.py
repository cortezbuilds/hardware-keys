# SPDX-License-Identifier: GPL-3.0-only
"""Stage the offline demo for private local use only."""

import argparse
from contextlib import ExitStack
import os
from pathlib import Path
import shutil
import stat


CRATE = Path(__file__).absolute().parent


def reject_links(path):
    if path.is_symlink() or any(parent.is_symlink() for parent in path.parents):
        raise ValueError("Staging paths must be free of symbolic links")


def stage(destination):
    target = Path(os.environ.get("CARGO_TARGET_DIR") or CRATE / "target").absolute()
    sources = {
        "host-session": target / "release" / "host-session",
        "qt_session.py": CRATE / "qt_session.py",
        "demo.py": CRATE / "demo.py",
        "COPYING": CRATE.parents[1] / "LICENSES" / "GPL-3.0-only.txt",
    }
    reject_links(destination)
    with ExitStack() as rollback:
        destination.mkdir(mode=0o700)
        rollback.callback(destination.rmdir)
        for name, source in sources.items():
            reject_links(source)
            if not stat.S_ISREG(source.lstat().st_mode):
                raise ValueError(f"Expected a regular file for {name}")
            binary = name == "host-session"
            if binary and not os.access(source, os.X_OK):
                raise ValueError("Release host-session must be executable")
            output = destination / name
            with source.open("rb") as src, output.open("xb") as dst:
                rollback.callback(output.unlink)
                shutil.copyfileobj(src, dst)
                os.fchmod(dst.fileno(), 0o700 if binary else 0o600)
        rollback.pop_all()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("destination", type=Path)
    args = parser.parse_args()
    try:
        stage(args.destination)
    except OSError as error:
        parser.error(error.strerror)
    except ValueError as error:
        parser.error(str(error))
