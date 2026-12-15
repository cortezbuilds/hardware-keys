# N11–N13 · Recovery and passkey lab

Use two approved, disposable ESP32-S3 boards. The [primary](../piv_lab/README.md)
keeps its existing OpenPGP keys and PIV signing key in slot 9C. The second
board runs Pico FIDO and creates its own keys. Recovery grants access to a
local test account. It cannot restore a lost private key or decrypt data
for that key. See [build notes and hardware evidence](../docs/recovery-fido.md)
and the [device boundaries](../SECURITY.md) before connecting hardware.

## Environment and offline checks

Run from the checkout root on Linux in a private Python 3.11+ environment.
Use `cryptography`, Python `fido2` 2.3.0 and native libfido2 1.17
(`libfido2.so.1`). Use the existing lab dependencies for the PIV client,
including PyUSB, pyscard, PC/SC, GnuPG and `yubikit` from
`yubikey-manager` 5.9.2. Both launchers import the PIV client.
The browser page requires WebAuthn JSON parsing and serialization, external
USB security key support and a board with CTAP credential management.

```sh
python -B -m unittest discover -s passkey_lab -v
```

These fixtures exercise software keys, protocol encodings, simulated device
boundaries and HTTP request checks. Review skips, especially native library
dependencies. Only the supervised steps below exercise the physical boards.

## Before either hardware test

- Unplug the Git signing YubiKey and all other security keys. Close competing
  card clients and browser sessions. Keep device connections fixed except
  for the explicit primary removal below. Do not select a phone, synced
  provider or built-in authenticator.
- Record the original service state, device permissions and
  [host isolation baseline](../acceptance/isolation.py). Use a trusted,
  unrecorded terminal. Disable core dumps and tracing, unset `FIDO_DEBUG`
  and leave Python debug logging off. Enter PINs only at the corresponding
  hidden terminal or browser prompt. Never put them in a command, environment
  variable, transcript or screenshot.
- Identify each board by tracing the native USB cable to its Linux port.
  Use the local variable names below in your shell. Recheck after any
  replug. Never choose the first HID node automatically.

| Shell variable | Required value |
| --- | --- |
| `PRIMARY_PORT` | Native USB topology of the existing OpenPGP/PIV board |
| `BACKUP_PORT` | Distinct native USB topology of the approved Pico FIDO board |
| `HID` | That board’s exact readable and writable `/dev/hidrawN` node |
| `CERTIFICATE` | Absolute path to the primary’s original, valid M1 public OpenPGP armor |
| `PIV_DIRECTORY` | Private parent of `piv-9c/ca.der` and `piv-9c/leaf.der` |

Use USB device names from `/sys/bus/usb/devices` for the ports. A serial
TTY is a different interface. Compare the parent of the HID interface under
`/sys/class/hidraw` with the selected USB device. The [target check](target.py)
requires a single matching `2e8a:10fe` board and FIDO report descriptor.
It binds the selected USB enumeration and character device. This check
cannot authenticate the firmware. The browser chooses its own authenticator,
so physical isolation remains essential.

Use the second board’s already configured lab FIDO PIN. The launchers
expect 6–63 ASCII digits and all eight retries. The primary PIV profile
requires the lab default PIN and all three retries. Stop on any unexpected
prompt, changed device or reduced retry count. Never guess a PIN.

## Rehearse loss and recovery with libfido2

Connect both boards. The primary must be the sole PC/SC reader. Keep its
public files owner-only (0600) and private directories at 0700, without
links. Check certificate validity before testing. An expired certificate
requires separate attention. Do not rerun provisioning to continue.

```sh
python -B -m passkey_lab \
  --primary-port "$PRIMARY_PORT" --certificate "$CERTIFICATE" \
  --piv-directory "$PIV_DIRECTORY" --backup-port "$BACKUP_PORT" --hid "$HID"
```

1. The primary signs a fresh enrollment challenge with PIV 9C. The backup
   creates a separate, non-discoverable ES256 credential. Enter the matching
   board’s PIN for each request. Press and release BOOT on the second board
   once for each FIDO presence request. Aim for the first five seconds.
   The firmware counts the 15-second release deadline from the start of
   the request. Leave RESET alone.
2. A fresh primary login authorizes backup enrollment. The backup signs
   an assertion to prove possession. The in-process WebAuthn relying party
   uses `http://localhost:8000` as its test origin without opening a server.
   It requires both user presence (UP) and user verification (UV).
3. At the removal prompt, unplug **only the primary’s native USB cable**.
   Leave the backup connected. Press Enter once the primary is absent.
   Keep serial power connected. This simulates loss of access without
   erasing the primary.
4. Expect primary login to be denied, a fresh backup assertion to authorize
   recovery, and a separate backup login to succeed. Revocation applies
   only to this in-memory account. The CLI must complete with three verified
   assertions including backup enrollment. It exports no private keys.

## Check a discoverable passkey in a browser

Keep only the second board available as an authenticator. Use a fresh,
unsynced browser profile with extensions disabled and no virtual authenticator.
Use a single guarded launcher to test the same credential in two profiles.
Open the same URL in the second profile and sign in before deletion. Reserve `python -B -m passkey_lab.rp`
for fixtures because it lacks the device and deletion checks.

```sh
python -B -m passkey_lab.browser --backup-port "$BACKUP_PORT" --hid "$HID"
```

1. Enter the FIDO PIN at the terminal to check that the resident store is
   empty. Stop if anything is already present. Open the exact printed
   `http://localhost` URL, including its port. Keep the process running.
2. Choose **Create passkey**, then **USB security key**. Follow the browser
   PIN and presence prompts for the second board. Registration saves a
   credential on the board. Never enter a PIN in a web form.
3. Choose **Sign in** without supplying a username. The request has no
   credential allow-list. Require a verified result with UP and UV.
   Return to the terminal and press Enter after the successful login.
4. To remove the lab credential, type `DELETE` when requested and enter
   the FIDO PIN again. Any other answer leaves the passkey in place.
   The [store check](resident.py) requires exactly one credential matching
   the current localhost account, ID and public key.
   Require a zero count and empty enumeration after the targeted deletion.
5. Keep the same server open. Select **Sign in** again. Expect no successful
   assertion. A timeout or cancellation alone cannot prove deletion. Record
   the browser’s response separately from the store check, then press Enter
   in the terminal to exit. An unchanged login count alone cannot show
   whether the browser tried to sign in.

## Cleanup and reporting

On an interrupted registration or uncertain deletion, stop and inspect
the selected board before proceeding. Closing a tab or restarting the
service cannot remove a stored credential. Never reset a token, delete
unrelated entries or retry a write blindly.

Close the temporary profile and local server. Restore the original device
permissions, cabling and PC/SC state, then compare the host baseline.
Reconnect the signing YubiKey only after lab clients exit. Report browser
and library versions, expected and observed behavior, UP and UV, removal
and deletion checks, and any gaps. Keep identifiers, credential material,
device paths, raw logs and browser captures private.
