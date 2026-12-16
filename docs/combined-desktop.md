# Batch 6 · Combined desktop on Linux

[Issue #63](https://github.com/cortezbuilds/hardware-keys/issues/63) adds
one explicit profile, `canokey-combined-lab`, for the initialized
[Batch 4 application](bringup.md#build-and-simulation) after
[Batch 5 cleanup](coexistence.md). It displays public state from OpenPGP,
PIV, FIDO2 and OATH on a single disposable ESP32-S3. **Verify restarts
the board.** Refresh reads the four applets without a firmware restart.

## Before opening the window

- Use an independently identified and initialized lab board with both
  cables physically traced. Record the native and WCH USB port paths
  separately and confirm which Linux tty belongs to the bridge. Selecting
  the wrong serial cable can reset unrelated equipment before the ROM can
  be identified. Remove the signing token, other native lab cables and
  other FIDO devices. Leave BOOT released. Only the approved WCH serial
  device may be accessible to this user.
- Use the existing [independent ROM identity record](oath.md) from
  initial identification. It must be an absolute path to a private regular
  file, owned by the operator, mode 0600, with one link. Its content is
  the lowercase SHA-256 digest of the uppercase twelve-digit ASCII MAC
  representation, with an optional final newline. Never learn a replacement
  identity from the current USB device. Keep this file and both port paths
  private.
- Use a non-root session with temporary access to the selected serial,
  USBFS and hidraw nodes. Close other card, serial and FIDO clients. Start
  with both the host PC/SC service and its socket inactive. Leave
  `PCSCLITE_CSOCK_NAME` and `FIDO_DEBUG` unset. Disable tracing, debug
  logging and core dumps. The window never requests elevated access.
- The physical run used Linux, Python 3.14, PySide6 6.12.1, esptool 5.7.0
  with no custom configuration, pyserial 3.5, pyscard 2.3.2,
  cryptography 51.0.1 and python-fido2 2.3.0. The
  [isolated reader](../oath_lab/transport.py) requires pcsc-lite,
  libccid, user namespaces, `/usr/bin/bwrap`, `/usr/bin/pcscd` and
  `/usr/lib/pcsc/drivers/ifd-ccid.bundle/Contents`.

From the repository root, set `PORT` to the confirmed native topology,
`UART` to the bridge topology, `SERIAL` to the bridge's absolute tty
path and `IDENTITY` to the record above. Use the reviewed environment.

```bash
umask 077
ulimit -c 0
python3 -B -m key_overview --profile canokey-combined-lab \
  --port "$PORT" --uart "$UART" --serial "$SERIAL" --identity-file "$IDENTITY"
```

## Verification and identity

1. At launch the window checks Linux metadata. No target is selected.
   Check the physical pairing, click **Select this board** and then **Verify**.
   Cancel a pending operation with **Cancel**. Keep cables connected until
   cleanup finishes. Cancellation discards the result and requires selection
   again. No operation retries automatically.
2. The [adapter](../device_profiles/adapters/combined.py) requires a unique
   composite device, exact interfaces and FIDO report, a matching hidraw
   node and the specified serial bridge and tty. The private test USB ID
   is shared. The running image has no USB serial. The
   [comparison](../combined_lab/compare.py) pins the original bridge and
   tty, enters ROM, matches the stored digest and correlates the ROM
   identity on the native port. It checks revision, chip protections
   and flash size before reading fixed ranges via the ROM with no stub.
3. The app checks 85 sectors (340 KiB) covering bootloader, partition
   table and application, including erased tails, and the 64-byte public
   marker against the [pinned manifest](../firmware/bringup/expected.json).
   No key volume or standalone OATH data is read by this comparison.
   A restart must produce fresh native and HID nodes on the same ports.
   If Linux grants access a little later, the wait stays on those nodes.
4. Each job uses a new process. The [public checks](../combined_lab/overview.py)
   require one private PC/SC reader with the expected ATR and exclusive
   T=1. Only the selected USB node is passed through to the isolated
   daemon. The worker finishes the card reads and closes the reader
   before it opens the matching FIDO HID interface. Both interfaces
   stay attached. Requests run sequentially.
5. **Refresh** or **Ctrl+R** checks the live binding and repeats the
   public checks. Firmware comparison is tied to that enumeration.
   Missing or changed routes, failure or cancellation clear the display.
   Reconnection requires selection and a fresh ROM comparison. The first
   complete public snapshot remains the reference for this window across
   reconnections. Closing the window discards it.

## Physical capability matrix

The expected state is deliberately narrow. Any unrecognized value or
incomplete response suppresses the entire report. Only fixed labels and
counts reach the screen. The application does not retain a transcript.

| Check | Required behavior | Observed on the approved board |
| --- | --- | --- |
| Select and deselect | No device operation until Verify | Selection enabled Verify, deselection disabled it |
| Cancel during ROM work | Release the pinned serial device, restart, discard partial data | Cleared in 2.37 s from launch of the job, firmware returned, manual selection required |
| Verify | Compare all fixed ranges and four profiles | Passed in 29.39 s, including restart |
| Refresh | Check the same devices and public snapshot without restart | Passed in 2.07 s, enumeration unchanged |
| OpenPGP | Three distinct P-256 points, matching metadata, signature count at least seven, touch off, full tries | 13 signatures, all three touch settings off, user and admin each at 3 |
| PIV | Separate generated P-256 signing key, matching lab leaf and policy, stable CHUID, full PIN and PUK budgets | 9C populated, both at 3 |
| FIDO2 | Matching GetInfo profile and retry count | PIN configured, 8 tries, 1 free discoverable slot |
| OATH | Same valid handle and empty active inventory on the combined volume | Empty, handle unchanged |
| Remove native USB at idle | Keep serial powered, retire selection and clear every field | Cleared, stale Refresh refused |
| Reconnect on the same port | No automatic selection, compare again, require the original public snapshot | Fresh USB and HID nodes, same bridge, Verify in 29.41 s and Refresh in 2.28 s |

Timings describe one run. A local Qt driver used the real window controls
and checked the resulting labels. It compared each complete result against
an independently collected pre-run snapshot. The supervisor also checked
the original standalone OATH digest, firmware, marker, boot health and
public applet snapshot after the visible session. All matched. Only the
supervisor used a temporary RAM stub for the independent readback.
The early backend trial stopped when Linux had created the HID node
before granting access. The corrected comparison waits for access on
the pinned enumeration and rejects any substitution.

The visible test driver reported that its window and worker had closed,
then its enclosing command returned 143. The cause was undetermined.
There was no residual daemon or private service directory. A separate
offscreen run used the normal Qt event loop and real hardware. It repeated
Verify and Refresh against the original snapshot, closed with no active
worker or child and returned zero. The host PC/SC service and socket
remained inactive. The host isolation and global Git baselines matched.

## Reproduce the offline checks

Start with the [Batch 5 revision](https://github.com/cortezbuilds/hardware-keys/commit/876fb25369d8bb5a3cf642ed94764c01147bc795)
and the #63 host changes. Use the same [pinned code](third-party.md)
and [offline build environment](../firmware/bringup/README.md#build-and-simulate-offline).
From the checkout root run the following without attaching a device.

```bash
set -euo pipefail
umask 077
ulimit -c 0
export QT_QPA_PLATFORM=offscreen
python3 -B -m unittest device_profiles.test_profiles device_profiles.test_canokey device_profiles.test_combined
python3 -B -m unittest discover -s key_overview
python3 -B -m unittest discover -s combined_lab -t .
python3 -B -m unittest discover -s oath_lab -t .
python3 -B -m unittest discover -s firmware
OUT="$(mktemp -d)/build"
python3 -B firmware/bringup/reproduce.py "$CORE" "$DEPS" "$COMPONENTS" "$OUT"
for tree in one two; do
    python3 -B -m combined_lab.simulate "$OUT/$tree"
done
```

The two clean builds matched the manifest, including the compiler plans,
map, RAM use, three payloads, ELF and first-install marker. The reviewed
app SHA-256 remains
`ecc6980bebbeb8fbe2a91038866d117257dfa4e4bd40daebe6fd34276fdeefc7`.
The native simulations exercise applet logic and storage with test
transports. Synthetic host cases cover disabled profiles, wrong or reused
nodes, missing permissions, cancellation, late results, malformed responses,
profile drift and shutdown. None of those tests establishes physical USB
behavior. Only the table above describes the visible hardware run.

## Limits and rollback

- The app issues no PIN requests, credential operations, firmware writes,
  erases, key exports, policy changes or applet resets. It cannot enroll,
  recover or delete anything. Booting an uninitialized image can change
  storage. Do not use Verify as a discovery tool for unknown boards.
- A match does not establish hardware authenticity or prevent cloning or
  whole-image rollback. Flash remains readable. No CA trust, current
  certificate validity or private key possession is asserted. The FIDO
  result covers the advertised capabilities, available space and retry
  budget. It provides no unique credential identity. Empty OATH inventory
  does not establish physical deletion.
- On error stop, wait for cleanup and confirm both routes and the original
  identity independently. If a timeout left the board in ROM, release BOOT
  and restart only the designated board under supervision. Check boot
  health and the previous image before another attempt. Do not accept
  changed identities by restarting the app. Preserve the evidence privately.
- To withdraw this path, close the window and use the prior reviewed
  checkout in an isolated worktree. Disconnect the combined board to
  release temporary access, restore the original host service state and
  verify the host baseline. Keep the [reference desktop](../key_overview/README.md)
  on its own board. No firmware rollback is needed. Returning to the
  standalone OATH image requires separate approval and its original build.
