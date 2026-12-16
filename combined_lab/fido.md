# FIDO2 checks on the combined target

Use [fido.py](fido.py) only through the supervised combined run. The
[reference browser launcher](../passkey_lab/browser.py) is for a different
device. The combined session takes the verified board guard and a private
PIN callback. Both signing and reference devices must be absent. Keep
competing clients closed, including background browser processes. No
hardware action is authorized by this document.

## Dependencies and boundaries

Use the [local WebAuthn dependencies](../passkey_lab/README.md#environment-and-offline-checks)
on Linux with Python `fido2` 2.3.0 and `cryptography`. Disable core dumps and
debug tracing. Leave `FIDO_DEBUG` unset and keep `fido2.server` logging at
WARNING or higher. That library can log credential IDs at INFO. Never put
a PIN in a command, HTTP payload, environment variable or recording.

The host checks the same guarded hidraw node at each CTAP exchange and
compares the open file descriptor with the expected device and inode.
The pinned library's single-exchange method avoids automatically replaying
a busy request. Stop on any error or unexpected prompt. A timeout does
not establish whether an operation changed storage. Inspect the selected
device privately before deciding on recovery. There is no token reset,
bulk delete or retry loop in this test.

## Supervised sequence

1. On a freshly approved installation, `deny()` checks the single-slot
   GetInfo profile and all eight retries. Leave BOOT untouched for the
   first nonresident MakeCredential request. Expect a presence keepalive
   and OPERATION_DENIED after about 30 seconds. A missing reply fails.
2. Run `attest()` after the operator is ready. Press and release BOOT
   once at the host cue. The direct CTAP result for `lab.invalid` must be
   packed self-attestation with zero AAGUID, ES256 and no certificate.
   Verify the signature and rejection of an altered input. This proves
   possession of a credential key only. It does not authenticate the board.
3. `set_pin()` sets the disposable FIDO PIN once and confirms an empty
   store through authenticated credential management. No factory FIDO
   PIN is assumed.
4. Keep one `browser()` context and its in-memory account alive across
   the power cut. Use only its exact loopback URL and a new unsynced
   browser profile with no extensions, network destinations or virtual
   authenticator. Choose the external USB security key. Register and
   sign in once. The service requires user presence, verification and
   a discoverable credential. Login supplies no username or allow-list.
   Close that profile. Call `before_power_loss()` to verify the sole RP,
   user handle, credential ID and public key before the shared power cut.
5. The supervisor must observe actual power removal and identify the same
   board and peers on return. Call `reconnect(new_guard)`. The helper
   requires a new hidraw inode and a matching resident credential before
   reopening the login step. Use a fresh browser profile at the same
   URL to sign in again. Close the profile. The direct fixture, browser
   registration and two signed logins must advance counters from 1 to 4.
6. Only after both successful logins, `delete()` rechecks the exact
   credential and deletes it once. Require zero authenticated metadata
   count, NO_CREDENTIALS for both RP and credential enumerations and
   NO_CREDENTIALS for both discovery and explicit lookup of that ID using
   a verified PIN. Confirm full retries and capacity. Discard the temporary profiles and close
   the server. Logical deletion cannot prove erasure of flash contents.

A browser selects its own authenticator. Physical isolation is essential.
The direct attestation result and browser evidence are distinct because
a browser may strip attestation. The disposable PIN remains configured.

## Offline controls

Run from the checkout root with the host lab environment active.

```sh
python -B -m unittest combined_lab.test_fido passkey_lab.test_resident passkey_lab.test_rp
```

These in-memory tests use disposable software keys and no actual USB,
browser, network or power operations. They cover the discovery contract,
timeout classification, self-attestation, retry refusal, single-use
commands, logging, reconnection, exact-match deletion and RP validation.
