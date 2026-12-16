# Session simulation

From the repository root with a local checkout of the [pinned sources](../../sources.json)
including Core's three submodules, run the following on Linux with GCC.

```sh
python3 -B firmware/combined/session/run.py "$CORE"
python3 -B firmware/combined/session/run.py "$CORE" --sanitize
```

[Staging](../inputs.py) checks revisions and input digests before compilation.
The [runner](run.py) builds seven Core translation units and the [fixture](test_session.c)
in a temporary directory. Each scenario starts in a fresh process. Success
means all four scenarios passed. The second command adds AddressSanitizer
and UndefinedBehaviorSanitizer.

| Scenario | What the fixture checks |
| --- | --- |
| Presence | Real class loops share an APDU workspace. Pending PIV and OpenPGP markers and incomplete Bulk IN block HID. HID preserves a yielded card context. Slot discovery proceeds during the HID wait. A competing command cannot claim a second touch. A matching CANCEL interrupts the wait. Late and wrong-channel CANCELs cannot cancel a later wait. An unused wait reaches 30 simulated seconds across tick wrap. |
| Chains | The Core router requires a USB FIDO SELECT, retains the partial SELECT response for GET RESPONSE and excludes HID while a request or response chain is pending. A rejected SELECT clears the FIDO selection. A successful slot reset drops the request chain and selection. |
| Fragments | An incomplete HID PING larger than the inline buffer reserves the software PKE workspace. Competing CCID power-on and SELECT requests fail while it is reserved. The message expires after its 800 ms deadline across tick wrap, releasing the reservation. |
| Disconnect | Readiness drops during an HID wait. The port double rejects a fallback send and defers cleanup until the handler returns. A second detach drops a queued HID request and an incomplete APDU response. Reconnection requires fresh selection. |

Core supplies session management, APDU routing, applet poweroff dispatch,
FIDO APDU framing, CCID and CTAPHID protocol logic. The local headers replace
controller bindings. All USB callbacks, the clock, touch events, disconnect
policy and applet handlers are synthetic. The CTAP handler always prepares
a denial. This checks presence results and transport cancellation without
claiming authentication, PIN isolation, persistence, real scheduling or USB
interoperability. No credential, board or firmware image is involved.

The native checks use `-O2 -Wall -Werror`. The [fixture patch](response.patch)
gives the short bulk reply a complete response object and removes the cast
that triggered GCC 16.2.1's bounds diagnostic. It changes only this
temporary build. The [composite probe](../../composite/README.md) uses its
own CCID driver.

The [separate applet test](check_selection.c) runs under
[measure.py](../measure.py) with real applet handlers and no USB traffic.
