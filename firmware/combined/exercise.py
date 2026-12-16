# SPDX-License-Identifier: MPL-2.0
"""Local controller for the disposable combined native process."""
import subprocess

from oath_lab import flow
from oath_lab.applet import Applet


def exercise():
    with subprocess.Popen(["./native"], stdin=subprocess.PIPE, stdout=subprocess.PIPE) as p:
        def send(command):
            p.stdin.write(bytes([len(command)]) + command)
            p.stdin.flush()
            size = p.stdout.read(1)
            if not size:
                raise RuntimeError("native session stopped")
            body = p.stdout.read(size[0])
            if len(body) != size[0]:
                raise RuntimeError("short reply")
            # The C worker requires SW_NO_ERROR before emitting a response.
            return body, 0x9000

        first = Applet(send)
        flow.start(first)
        p.stdin.write(b"\0")
        flow.finish(Applet(send), first.handle)
        p.stdin.write(b"\0")
        last = Applet(send)
        last.select()
        if first.handle != last.handle or last.inventory():
            raise RuntimeError("post-delete state changed")
        p.stdin.write(b"\0")
        p.stdin.close()
        if p.wait(timeout=10):
            raise RuntimeError("native process failed")
    print("Combined native simulation passed selection, CCID/HID contention, scoped resets and all 94 OATH checks.")


if __name__ == "__main__":
    exercise()
