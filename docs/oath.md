# Phase B · OATH on a standalone ESP32-S3

[Issue #31](https://github.com/cortezbuilds/hardware-keys/issues/31) passed on
one disposable ESP32-S3 on 2026-12-16. The third board ran a separate
CanoKey Core OATH image. The other two boards retained their reference
images. The test did not require a YubiKey, a board PIN, a cloud service,
the desktop application or a change to the host clock.

## What passed

| Gate | Expected | Physical observation |
| --- | --- | --- |
| Identity | Pair the serial bridge with the native USB path through a ROM reset and compare the chip identity | ESP32-S3 revision 0.2, 16 MiB flash. Both paths matched before the approved erase. |
| Images and first boot | Three verified ranges before boot, no protection changes | Byte-for-byte bootloader, table and app readback passed. Single ready boot. Same protection fields, blank user block and six blank key blocks before and after. |
| USB and card | One exact lab descriptor set and one exclusive T=1 card | Full-speed CCID, one reader, ATR `3B 80 01 81`, SELECT version 0.1.0, valid store handle, empty LIST. |
| [HOTP](https://www.rfc-editor.org/rfc/rfc4226.html#appendix-D) | All ten six-digit SHA-1 answers | 0–4 before power loss, **5** on the first cold calculation, then 6–9. No replay. |
| [TOTP](https://www.rfc-editor.org/rfc/rfc6238.html#appendix-B) | Six timestamps across SHA-1, SHA-256 and SHA-512 | All 18 eight-digit published answers matched on each side of the power cut. |
| Boundary and rollback | Independent host HMAC at eight additional times for each algorithm | 24/24 before and 24/24 after. No device or host clock change. |
| Cold recovery | Both USB power paths absent, then same identity and store | Operator confirmed no power or light. Both paths stayed absent during the two-second observation. The cables were initially reversed at the hub. No command was sent until the original routing was restored. Both addresses changed. |
| Cleanup | Delete only the four named entries, check after each and reopen | Empty on the final LIST and a new connection. A separate read-only CLI invocation confirmed it again. Temporary serial access disappeared with unplug. Host PC/SC remained inactive. |

That is 94 physical calculations, comprising 10 HOTP, 36 published TOTP
and 48 extra time checks. The extra challenge sequence is one second before,
at, one second after and back to one second before each of two boundaries.
The boundaries are Unix second 30 and `30 × 2^32`. The latter crosses a
32-bit **step** counter. The host supplies the eight-byte big-endian
quotient of Unix seconds divided by 30. This checks supplied-time behavior,
including rollback, without asserting an on-board clock or replay protection.

## Reproduction and supervision

The [build and offline commands](../firmware/oath/README.md) pin inputs,
effective compiler plans and exact results. The lab used ESP-IDF v5.5,
esptool 5.7.0, Linux x86-64, Python 3.14, pyscard 2.3.2, pcsc-lite 2.5.5,
libccid 1.8.4 and bubblewrap 0.13.1. The native simulation uses Mbed TLS
3.6.8. Software tests used synthetic USB and flash data. The live run used
a separate serial/ROM supervisor and the same two-stage host flow, with the
ROM identity digest checked by the supervisor. The final CLI enforces that
check itself. It was rechecked read-only on the empty physical board.

1. Inspect [SECURITY.md](../SECURITY.md). Use a bare, disposable third
   board with no external power or wiring. Remove the Git signing token
   and other FIDO lab devices. Record reference enumerations. Map each
   third-board port independently by plugging one at a time. Two
   identical bridges cannot be distinguished by product ID alone.
2. With temporary access to the selected UART only, identify the chip
   in ROM and correlate native disappearance, ROM USB identity and return.
   Inspect security, download, read/write locks, key purposes, error
   indicators and blank user/key blocks without logging contents. Stop on
   ambiguity, nonfactory protections or any populated user/key block.
   Privately retain a digest from this independent identification. Compute
   `hashlib.sha256(bytes(esp.read_mac()).hex().upper().encode("ascii")).hexdigest()`
   in the verified ROM session and store just the lowercase hex digest in
   an owner-only regular file, mode 0600. Keep it outside the repository.
   Never derive the expected identity from the device under test after boot.
3. Require both clean builds to match and obtain separate erase authorization
   for that exact board. The supervisor rechecked the live ROM binding
   and protections before one full erase. It used esptool's write and
   verify APIs with the built image headers unchanged, bootloader at
   `0x0`, table at `0x8000`, app at `0x20000`. It compared all three
   readbacks before reset. This 4 MiB image layout leaves much of the
   16 MiB device unused. Erasing destroys **all** existing flash data.
   Recheck boot, protections and both paths. No general flasher is provided.
4. Use a fresh unprivileged process with the two USB paths, permission to
   access the native USB device and no running host PC/SC service or socket.
   The port values are Linux USB topology names from sysfs, distinct from
   changing USB addresses and tty names. Set `PORT`, `UART` and `IDENTITY`
   to the independently verified paths and local digest file. Confirm
   the read-only command reports the expected empty store before authorizing
   the second invocation.

```bash
set -euo pipefail
python3 -B -m oath_lab --port "$PORT" --uart "$UART" --identity-file "$IDENTITY"
```

Only for an approved trial on the disposable lab image, run once

```bash
python3 -B -m oath_lab --port "$PORT" --uart "$UART" --identity-file "$IDENTITY" --disposable
```

5. At the first pause remove **both** third-board cables, verify all power
   is gone, then enter `OFF`. Wait for the second prompt before reconnecting
   both to their original ports. Enter `READY` after boot. The second stage
   compares the original serial, fresh enumerations, store handle and exact
   inventory, finishes calculations, deletes the four fixtures individually
   and checks an empty store after reopening. Disconnect any temporary
   permissions and verify host state, including on failure.

The test VID/PID `cafe:4031` is absent from the tested driver table.
[The transport](../oath_lab/transport.py) builds a private one-entry
driver directory from the local system bundle and starts an unprivileged
pcscd in a new namespace with only the verified USB device node bound.
Its private socket is inside an owner-only directory. The daemon uses
`--disable-polkit` inside that namespace only. The client relies on the
tested libpcsclite honoring `PCSCLITE_CSOCK_NAME`. Use a trusted local
environment. The host reader configuration and services are left alone.
This verifies PC/SC with the isolated mapping, without claiming automatic
detection by an unmodified system driver table, USB certification or a
production VID/PID allocation.

## Failure and storage limits

- No real seeds, access codes or production keys. Any client with device
  access could operate these public fixtures. The board identifier and
  handle detect observed changes. They cannot authenticate a clone.
  This image uses [RAM-only virtual eFuses](https://docs.espressif.com/projects/esp-idf/en/v5.5/esp32s3/api-reference/system/efuse.html#virtual-efuses).
  Neither Secure Boot nor flash encryption is enabled.
- On first boot an entirely erased data partition is formatted, and the
  store and handle are created. A partial initialization, invalid active
  record or failed mount must stop the run. Never reformat on a read error.
  Deleting an entry sets its name length to zero. Such a slot counts as
  free regardless of its previous contents. Old bytes and previous flash
  pages can remain readable. Empty inventory proves logical deletion only.
- An interrupted write or lost reply can leave records or advance HOTP.
  Stop on any mismatch, I/O error, prompt cancellation or unexpected entry.
  Do not repeat a PUT, CALCULATE or DELETE or attempt to resume from a guess.
  The command has no disk-based resume or bulk reset. Preserve redacted
  evidence and inspect read-only. For a fresh trial, repeat identification
  and obtain new authorization before any erase. A failed boot may require
  recovery through ROM with a separately verified image. A flash erase
  cannot reverse physical eFuse changes.
- This test cut power **between** completed operations. Interrupted writes
  were simulated. No claim is made for a power cut during a live program
  operation, secure erasure, production authentication, another applet
  or a combined firmware image.
