# N03 · Hardware Keys desktop overview

This Linux Qt window reads one designated ESP32-S3 through the
[device health backend](../device_health/README.md). It shows the connection
state, OpenPGP key slots, remaining retries and five diagnostic results.
It has no PIN input, key management or firmware controls.

## Run

Use the M1 environment with Python 3.11+, PyUSB, pyscard, PC/SC, GnuPG,
scdaemon and PySide6 (Qt 6). Run from the checkout root. Confirm the
target's native USB port and set `PORT` to that Linux USB topology. The
board must be the sole supported target and sole PC/SC reader. Close other
card clients and make PC/SC available for a complete report.

```sh
python3 -B -m key_overview --port "$PORT"
```

The app checks the board at launch. **Refresh** or **Ctrl+R** repeats the
check after a service or card state change. A lightweight Linux sysfs watch
also triggers a refresh when matching devices appear, disappear or reconnect.
It does not repeatedly open smart-card sessions on an idle desktop.

The previous details clear while the check runs. If USB topology changes
during a check, the window discards the result and checks again. Closing
during a check lets the isolated GnuPG agent finish cleanup first.

## Read the display

- **Connected** requires all five layers to pass. The board illustration
  represents the lab target and is not an identity check.
- **Key slots** reports a known algorithm for a populated slot, **Present**
  for an unrecognized algorithm, **Empty** for a blank fingerprint, and a
  dash for unavailable data. The report does not exercise a private key or
  check certificate expiry.
- **Retries remaining** shows the independent user, administrator and reset
  code counters. A zero is a value reported by the card. A dash means no
  reading. No attempt is made to verify or change a PIN.
- **Diagnostics** stops at the first failed check. A stopped PC/SC service
  can leave USB and CCID descriptors visible while card details are unavailable.
  The app never requests administrator access. A listening PC/SC socket can
  activate its service.

For the same information as JSON, run

```sh
python3 -B -m device_health --port "$PORT" --details
```

Only approved algorithm labels, slot presence and numeric retry counts are
added to the health report. Keep device identifiers and raw GnuPG output
out of screenshots and public reports.

## Test without hardware

```sh
python3 -B -m unittest discover -s device_health -v
QT_QPA_PLATFORM=offscreen python3 -B -m unittest discover -s key_overview -v
```

The Qt fixtures cover populated and empty cards, removal and reconnection,
multiple devices and readers, each failed layer, changing devices during a
refresh, and shutdown. For a hardware check, compare the CLI to the window
on the same port, refresh once, then close and restore any temporary host
service changes.
