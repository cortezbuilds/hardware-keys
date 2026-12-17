# Hardware Keys desktop

With no arguments, `python3 -m key_overview` opens the
[offline signature exercise](../docs/preview.md). The installed
`hardware-keys` command includes only that exercise. The profiles below
require a source checkout, explicit arguments and a supervised lab setup.

Choose the profile that matches the installed image. For the initialized
four-applet board, follow the [combined lab guide](../docs/combined-desktop.md).
It needs two USB connections, the private ROM binding and **inactive** host
PC/SC. Verification restarts the board. The window offers no provisioning
or touch changes for that profile.

## Pico OpenPGP reference board

The default Linux Qt window reads one designated ESP32-S3 through the
[device health backend](../device_health/README.md). It shows the connection
state, OpenPGP key slots, remaining retries and five diagnostic results.
Launch and Refresh are read-only. After a successful check, **Set up touch**
and **Firmware** open separate guides. Each requires you to select the
designated board again. Use only a disposable lab card with the three
OpenPGP roles populated. Keep other readers disconnected.

## Run the reference profile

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
  reading. Refresh never verifies or changes a PIN.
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

## Set up touch

1. Choose **Set up touch** and select the lab board by native USB port.
   Check the port against the cable before selecting. The ESP32-S3 label
   identifies the supported lab profile. The firmware comparison below also
   checks the silicon. Neither check authenticates a device against cloning.
2. Select signing, decryption or authentication. Read the current setting
   and the proposed change. With touch on, press and release BOOT once
   during the flashing yellow request. With touch off, that role no longer
   needs a press. [See the measured behavior](../presence/README.md).
3. Confirm **Enable touch** or **Disable touch**. Only this action starts
   `/usr/bin/pinentry-qt`. Enter the board's OpenPGP administrator PIN
   there. Cancel in the guide or in pinentry to stop before authentication.
   Never use the Git signing key's PIN. No default credentials are included.

The guide handles one reversible touch flag at a time. It does not enroll
keys, change PINs or offer the permanent lock. It requires the lab's
unmodified PIN format, all three administrator retries, three distinct
key fingerprints and supported touch flags. It checks the board, reader,
settings and keys again after the prompt and before writing. It requests
administrator logout and reads back the result in a new session. A wrong
PIN can consume a retry. If the result is uncertain, close the guide and
inspect the settings again. No automatic retry or rollback occurs. To
restore a previous policy, select the same role and confirm the inverse
change after checking its current value.

The prompt exchanges digits over local pipes. The program does not save
the PIN, pass it in arguments or display driver exceptions. Python and the
PC/SC stack can make temporary copies. Run only on a trusted lab host,
with tracing, debug logging and core dumps disabled.

## Verify firmware

Follow the [combined build instructions](../piv_lab/build.md). Select
**Firmware**, confirm the native port, then choose the application
`pico_openpgp.bin`. Use a regular local file without symbolic links or
additional hard links. File validation requires Linux `/proc/self/fd`.
The guide displays the source revisions and expected SHA-256 from the
reviewed code. It accepts only the 571,360-byte combined ESP32-S3 image.
The pinned digest provides a comparison to this build, not a vendor
signature or an attestation of the running code.

**Verify and simulate** checks the header, chip ID, size, complete digest
and embedded hash. A simulated installation in memory checks the
application at `0x20000`, erased padding through `0xabfff` and every byte
outside those sectors. This works without serial access.

For a live comparison, confirm both cables belong to the same board,
release BOOT and close all card and serial clients. Start with the
confirmed WCH serial node and esptool 5.7.0 in the same Python environment.
The desktop app does not grant itself permissions.

```sh
python3 -B -m key_overview --port "$PORT" --serial "$SERIAL"
```

After simulation, tick the cable confirmation. Only **Restart and compare**
interrupts the card. The guide rechecks the
file and repeats the simulation before opening the serial port. It checks
the sole WCH bridge, native USB disappearance, ESP32-S3 ROM, MAC binding,
lab protection flags and physical 16 MiB flash capacity. The image uses
the original 4 MiB layout. The ROM reads only the pinned bootloader,
partition table and application ranges. The guide compares SHA-256 in
memory and requires a new USB enumeration with the original identity,
OpenPGP keys and settings. Keep both cables connected until it finishes.
There is no firmware writer in the guide. If a reset or comparison fails,
leave BOOT released, check the board and use RESET if necessary. Refresh
and inspect the result before attempting another comparison.

## Test without hardware

```sh
python3 -B -m unittest discover -s device_health -v
QT_QPA_PLATFORM=offscreen python3 -B -m unittest discover -s key_overview -v
```

The Qt fixtures cover populated and empty cards, removal and reconnection,
multiple devices and readers, each failed layer, changing devices during a
refresh, shutdown, explicit selection, cancellation, altered images, serial
identity and restart failures. For a hardware check, compare the CLI to the window
on the same port, refresh once, then close and restore any temporary host
service changes.
