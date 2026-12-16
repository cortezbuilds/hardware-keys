# Sequential acceptance on one disposable ESP32-S3

This harness requires the [separate four-applet image](../firmware/bringup/README.md).
For the read-only Qt session on an already initialized board, use the
[combined desktop guide](../docs/combined-desktop.md) instead of this
enrollment procedure. This harness grants no authority to alter a board.
It provides no auto-selection, general provisioning or firmware update. Use only a
separately approved, isolated test host and public lab inputs. Keep signing
tokens, other native token cables and production accounts out of the run.

For [Batch 5](coexistence.md), follow the same installation, isolation
and fresh enrollment requirements, then switch to the contention
procedure before creating any FIDO credentials.

## Reproduce the offline checks

Use the [build procedure](../firmware/bringup/README.md#build-and-simulate-offline),
[card tools](cards.md), [WebAuthn environment](fido.md) and
[OATH transport dependencies](../docs/oath.md). Run from the checkout
root. Keep core dumps, tracing, hardware debugging and verbose client
logging off. Use new private directories for all test artifacts.

```bash
ulimit -c 0
umask 077
python3 -B -m unittest discover -s combined_lab -t .
python3 -B -m unittest discover -s oath_lab -t .
python3 -B -m combined_lab.simulate "$OUT/one"
python3 -B -m combined_lab.simulate "$OUT/two"
```

[simulate.py](simulate.py) drives the linked Linux applets and USB
controller double. Each executable starts with fresh simulated flash.
It checks both PIN-less resident refusal and successful PIN-authorized
registration. A local CTAP client supplies the browser messages. It
does not run a browser or load the OpenSC module. See the [physical
record](../docs/bringup.md) for what was actually tested on the board.

## Supervised procedure

1. Review the [security checklist](../SECURITY.md) and exact build digests.
   Confirm the old and new maps, first-boot effects, recovery files and
   operator authorization. Check the actual hub routes, ROM identity,
   revision, flash capacity, locks, secure boot, encryption and fuse state.
   Keep the binding, raw data, individual device digests and logs private.
   Stop on ambiguity, any unexpected protection or any competing token.
2. On the separate OATH layout, [layout.py](layout.py) compares both
   manifests, verifies installed images and erased sector tails, checks
   the complete new region for blank space and hashes the **entire**
   reserved standalone OATH store. Check again immediately before writing.
   Require explicit approval for each replacement. Keep the approved
   payloads within the reviewed sector envelopes. Read back the complete
   images, marker, erased padding and preserved region before first boot.
   Require normal startup, a second verified boot and an independent
   check of the memory and USB reports before enrollment.
3. [Binding.capture](target.py) fixes both ports, both USB nodes, the
   complete interface layout, the HID report and its device node for one
   enumeration. It cannot prove the identity or firmware by itself.
   Use [private_service](service.py) in a fresh process as an unprivileged
   user. Require inactive host PC/SC, one isolated libccid device, a
   private socket, one exact reader and exclusive T=1. Use a single
   supervisor to serialize clients. Check GetInfo and retries, the empty
   inventories, card profiles and counters before any credential.
4. Use [workflow.enroll and exercise](workflow.py) with disposable PINs,
   the verified OpenSC module and an explicit operator-ready callback.
   Follow the [card checks](cards.md). Keep public peer state private.
   The callback runs only after the refusal test. Leave BOOT released
   until the supervisor signals the positive trial.
5. Close the card client and daemon. Use one [Ceremony](fido.py) for
   `deny`, `attest` and `set_pin`. Wait for operator readiness before
   the positive test. Use [workflow.resident](workflow.py) for the
   [browser checks](fido.md). The browser callback must use the exact
   loopback origin, wait for the requested transaction and close its
   isolated profile. No cloud accounts, extensions or virtual devices.
6. Between the two username-free logins, load only the four [public OATH
   fixtures](../docs/oath.md) and run the first 47 checks. Close all
   clients. The supervisor must observe both USB paths absent together
   and obtain confirmation that the board has no remaining power source.
   After reconnection to the same ports, verify ROM identity, image,
   preserved region, startup readings and a fresh binding. Never infer
   a power cut from a changed node alone.
7. Match the original card keys, certificates, retry state, counters,
   combined OATH handle and inventory before continuing. Verify the
   resident credential, second login and next 47 OATH results starting
   with HOTP counter 5. Confirm scoped removal of the fixtures and the
   single verified passkey. Require both discovery and explicit-ID
   assertion failures and recheck all peers. Compare the reserved
   standalone OATH digest again. Discard temporary profiles and homes.
   Verify removal of temporary permissions and unchanged host state.

After any uncertain reply stop, isolate the device and inspect only
read-only evidence. Never repeat a PIN submission, enrollment, assertion
or deletion automatically. A physical interruption or an unusable volume
can require a new authorization. The standalone firmware and combined
image have distinct handles and cannot consume each other's data.
