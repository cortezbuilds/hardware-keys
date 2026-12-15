# N02 · ESP32-S3 device health

From the checkout root, use the [M1 USB environment](../usb_checks/README.md)
with Python 3.11+, PyUSB, pyscard, PC/SC, GnuPG and scdaemon. Confirm the
target's native USB port first. Set `PORT` to that Linux topology locally.
The lab board must be the sole PC/SC reader. Keep other card clients idle.

```sh
python3 -B -m device_health --port "$PORT"
```

This checks the current connection without a PIN, private-key operation,
certificate import or configuration change. It selects the OpenPGP application
and uses a fresh agent with pinentry disabled. It does not start or stop
system services explicitly. A listening PC/SC socket can activate the daemon.

| Layer | What the full check establishes | First check on failure |
| --- | --- | --- |
| `usb` | One supported device on the specified port with a valid serial format | Native cable, port and USB permissions |
| `ccid` | Both CCID interfaces and endpoint descriptors match the M1 build | Firmware and USB layout, then raw check below |
| `pcsc` | Reader selection, card connection and expected ATR | PC/SC service, driver, competing clients and reader count |
| `applet` | OpenPGP SELECT succeeds and the application ID matches USB | Applet selection and firmware identity |
| `agent` | Isolated GnuPG sees the same reader and card | GnuPG, scdaemon and agent cleanup |

A failure identifies the first unsuccessful check. It cannot establish
the underlying cause. The device identity checks support continuity only.
A passing report makes no claim about private keys, PINs or signing.

## Optional card details

Use `--details` for the same redacted card summary as the
[desktop overview](../key_overview/README.md). The full check adds
`card.slots` (sign, decrypt, authenticate) and `card.retries` (user, reset,
admin) on success. A null slot is empty. A missing card object means the
details are unavailable or were not requested. This option and raw mode
are mutually exclusive.

## Direct CCID diagnostic

Only with PC/SC and its socket stopped and the USB interfaces released, run

```sh
python3 -B -m device_health --port "$PORT" --raw-ccid
```

This adds ten standard GetSlotStatus exchanges and one WebCCID comparison.
It skips the three higher layers and never detaches a kernel driver. Restore
any service changes separately. After releasing raw USB, run the full check
with PC/SC available.

## JSON and exit status

A successful full check exits 0 and prints one JSON object.

```json
{"gate":"N02","mode":"hardware","status":"pass","scope":"stack","evidence":{"usb":"pass","ccid":"pass","pcsc":"pass","applet":"pass","agent":"pass"}}
```

A failed probe exits 1 with `failed_layer` and a fixed `reason`. Subsequent
layers are `skipped`. Raw checks use `scope: raw_ccid`. Invalid arguments
exit 2 with a redacted error. Reader names, serials, application IDs, ports,
exception messages and command output stay out of the report.

## Synthetic checks

```sh
python3 -B -m unittest discover -s device_health -v
```

These fixtures inject failures at each boundary and check both output
streams for synthetic sensitive values. They require no hardware or services.
