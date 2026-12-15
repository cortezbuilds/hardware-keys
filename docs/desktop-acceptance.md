# N09 and N10 desktop acceptance

On 15 December 2026 the lab ran the [desktop guides](../key_overview/README.md)
on KDE Wayland with one designated ESP32-S3. The host used Python 3.14.10,
PySide6 6.12.1, PyUSB 1.3.1, pyscard 2.3.2 and esptool 5.7.0. The board
ran the [combined image](../piv_lab/build.md) from the N05–N08 run.
The application compared both independent builds with the same pinned
SHA-256 and simulated both successfully.

## Offline checks

Run the following from the repository root in the lab environment. Set
`SDK` to the pinned Pico Keys SDK checkout from the build guide.

```bash
set -euo pipefail
export QT_QPA_PLATFORM=offscreen
for suite in prep usb_checks acceptance git_signing device_health key_overview presence piv_lab
do
    python3 -B -m unittest discover -s "$suite"
done
bash piv_lab/kat.sh "$SDK"
```

All 169 tests passed, including 53 desktop tests. The AES known-answer
checks passed too. Fixtures exercised all three touch roles, changed card
identities, no-op and permanent policies, prompt cancellation, redaction,
uncertain writes, image tampering, incompatible targets, simulated flash
boundaries, accidental repeat clicks and serial recovery failures.

## Physical run

The operator used the guides in the real Wayland window through Qt test
events. The native PIN dialog ran on an isolated virtual display. Only
the disposable lab administrator PIN was needed. No credential automation
is part of the application.

| Check | Expected outcome | Observed |
| --- | --- | --- |
| Select and review | No implicit target, role or write | Selected the port, previewed signing and dismissed the guide. Card state matched its baseline. |
| Cancel protected entry | Stop before authentication | Cancelled pinentry-qt. The app stopped and fresh inspection confirmed unchanged settings and counters. |
| Enable signing touch | Only signing requires a press | Fresh readback showed signing on and decryption and authentication off. |
| Restore signing touch | Original settings and keys | Fresh readback showed all three off and the same three populated OpenPGP roles. |
| Reject altered files | No serial comparison offered | Changing a payload byte failed the digest check. Changing the chip field failed compatibility. |
| Simulate the intended file | Verify the application and all modeled flash boundaries | The reviewed 571,360-byte file passed. Restart needed a separate cable confirmation. |
| Compare installed images | Match all three pinned regions and recover the same card | ROM comparison and return took about 37 seconds. The bootloader, partition table and application matched. The board returned with a new USB enumeration. |
| Check recovery | Match the earlier credentials and settings | All five desktop checks passed. The original OpenPGP certificate matched all three roles. User and administrator each had three tries. The PIV 9C certificate still matched its key. |

The only persistent board setting exercised was the reversible signing
touch flag, which was restored. The install was simulated in memory.
The live serial operation restarted the board and read the public image
ranges without flashing or reading key storage. Neither the negative image
tests nor the matching digest demonstrate secure boot or rollback protection.
See the [guide](../key_overview/README.md) for limits and recovery.
