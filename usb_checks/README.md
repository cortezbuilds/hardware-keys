# M05–M09 · Native USB and middleware

Run the synthetic suite from the repository root with Python 3.11 or newer.

```sh
python3 -B -m unittest discover -s usb_checks -v
```

The tests simulate transports, card status and subprocesses. They need no USB
access, daemon or keys. Physical acceptance requires both phases below on the
authorized board after M04, with the M17 baseline active. Only the lead runs
them. Stop at the first nonzero exit. Never use the Git signing token for these
checks.

## Raw USB

Set `PORT` to the verified **native** Linux USB topology from M02, in the form
`bus-port.port`. Set `LAB` to the existing, owned, mode 0700 M17 run directory
outside the checkout. Leave `$LAB/gnupg` absent and do not export GNUPGHOME.
Use PyUSB and libusb with access restricted to the approved device. Ensure
PC/SC and any other clients have released the interfaces. Record the original
service and socket state so the lead can restore it later.

```sh
python3 -m usb_checks raw --port "$PORT" --home "$LAB/gnupg"
```

Follow the stderr prompts to disconnect and reconnect **only native USB** on
the same physical port within 120 seconds per step. Keep serial connected.
This procedure does not test cold boot.

* M05 requires one Pico OpenPGP, the same native port and serial, and the
  pinned [SDK descriptors](https://github.com/polhenarejos/pico-keys-sdk/blob/c9a722795cc8ded53738fd5a7d2a854c4d2d7e48/src/usb/usb_descriptors.c)
  before and after reconnection. Standard bulk endpoints are 01/81, interrupt
  IN is 82, and WebCCID bulk endpoints are 03/83.
* M06 claims both interfaces without detaching drivers. It requires ten
  consecutive standard GetSlotStatus exchanges within three seconds each,
  then one WebCCID comparison. The [issue 57](https://github.com/polhenarejos/pico-openpgp/issues/57)
  regression fails on a missing bulk reply even if the interrupt endpoint
  received data. See [SDK PR 43](https://github.com/polhenarejos/pico-keys-sdk/pull/43).
* M07 powers on through standard CCID, compares the full
  [pinned ATR](https://github.com/polhenarejos/pico-openpgp/blob/9b232765dc32859ff5ba59856aa13562be18e51c/src/openpgp/openpgp.c#L294)
  and requires OpenPGP SELECT to end in 9000. It releases the handles and
  saves a private digest of port and serial in `$LAB/m07-usb.sha256`.

## PC/SC and GnuPG

For M08, install a CCID driver that [lists 2E8A:10FF](https://ccid.apdu.fr/ccid/idProduct.html),
PC/SC Lite, pyscard and GnuPG with scdaemon. On an up-to-date CachyOS lab host
the relevant packages are `ccid`, `pcsclite`, `python-pyscard` and `gnupg`.
Start the PC/SC socket after M07 and keep other smart-card readers disconnected.
Do not widen host USB permissions or edit system-wide driver tables.

```sh
python3 -m usb_checks middleware --port "$PORT" --home "$LAB/gnupg"
```

M08 checks the M07 binding, opens the sole Pico reader, compares the ATR and
releases it. Follow the prompts again. The reader must disappear and return
with the same USB identity, PC/SC name and ATR. M09 creates an isolated home
and agent, sets [disable-ccid and reader-port](https://www.gnupg.org/documentation/manuals/gnupg/Scdaemon-Options.html)
in that home, and runs `gpg --card-status` three times. Each check requires
the same single reader and the full OpenPGP AID derived from the
[firmware's serial mapping](https://github.com/polhenarejos/pico-openpgp/blob/9b232765dc32859ff5ba59856aa13562be18e51c/src/openpgp/openpgp.c#L354).
These continuity checks cannot authenticate the device cryptographically.

Only the redacted JSON lines on stdout belong in evidence. Transport errors
carry a separate `libusb_errno` field. Record any kernel USB errors separately
by count and error code. Do not publish raw logs, reader names or either digest.
After success M10 takes over the isolated agent and `$LAB/gnupg/m09-card.sha256`.
M09 attempts to stop only its own agent on failure. In all cases follow M17
cleanup, including verification that the isolated agent stopped, removal of
private state and restoration of the previous PC/SC service and socket state.
