# OpenPGP and PIV acceptance · Batch 4

These helpers have no discovery or install command. Only the lead's
separately approved disposable combined target, pinned firmware and
isolated PC/SC service may supply the checked card connection. Remove
all reference devices and the Git signing token before any card access.
Use one process, one verified reader and no other card clients.
The USB descriptors and zero OpenPGP serial cannot identify the board.
Recheck the board and connection before every exchange.

## Offline checks

Run from the repository root with Python, cryptography, GnuPG including
gpgv, Git and OpenSSH installed. The fixture creates fresh software keys
in memory only for the public verification tests.

```bash
python3 -B -m unittest combined_lab.test_cards
```

[Packet checks](packets.py) are specific to P-256, OpenPGP v4, SHA-256
signatures and the tested GnuPG ECDH packet encoding. A different
encoding stops the run. The public verifier uses a private temporary
directory with no agent startup, key lookup or user Git configuration.
Its keyring and local repository disappear on exit. Never push, export
or reuse those test objects.

## Physical procedure

1. Pass a guarded raw APDU exchange to [enroll](cards.py). It returns
   response bytes and an integer status word. The caller provides the
   authorized disposable PINs in memory only. Do not pass them in arguments,
   environment variables, files or logs. Require the exact factory profiles,
   unspent budgets, empty OpenPGP slots and absent PIV key and certificate.
   Generate three independent OpenPGP keys on the board, bind their
   fingerprints and dates and issue a one-day OpenPGP certificate. Generate
   a separate PIV 9C signing key. A temporary P-256 issuer signs the one-day
   X.509 leaf. Check slot origin, policy, key, certificate and peer identity.
   Keep the returned public state private and scoped to this run.
2. Run `exercise` once. GnuPG verifies a fresh detached signature and rejects
   altered data. GnuPG encrypts 320 binary bytes to the exact ECDH subkey.
   The card performs ECDH, the host unwraps the AES session key, and GnuPG
   checks the encrypted payload and returns the original bytes. Only an
   anonymous pipe conveys the session key to GnuPG. Verify a fresh local SSH
   signature and reject an altered challenge with `ssh-keygen -Y verify`.
   No server or SSH agent participates.
3. The card signs the exact Git commit and annotated tag payloads. Write
   the signed objects directly to the temporary repository and require
   both Git and gpgv to validate each under the expected primary key.
   gpgv must reject altered versions. This verifies signed Git objects
   independently of the workstation's Git signing configuration.
4. Enable temporary touch for the OpenPGP signing slot. Keep BOOT released
   for the first trial. Require a specific refusal after approximately 30
   seconds and no counter increment. The lead waits for readiness before
   the second trial. A fresh press and release must yield a valid signature.
   Read back the original policy after restoring it.
5. Call `observe` before and after the PKCS#11 step and across power loss.
   Compare all three OpenPGP points, fingerprints and dates, PIV cardholder
   identity, 9C key, certificate, policies, retries and final signature count.
   Stop on any difference. The OpenPGP signature counter must follow this
   exact progression.

| Stage | Expected cumulative signatures |
| --- | ---: |
| Fresh card | 0 |
| User ID certification and two subkey bindings | 3 |
| Detached signature, binary decryption and SSH | 4 |
| Git commit | 5 |
| Annotated tag and subsequent refusal without a press | 6 |
| Successful presence trial and all peer rechecks | 7 |

Close the raw connection before calling `pkcs11`. Use a clean process with
the verified private library directory as its sole `LD_LIBRARY_PATH`.
The tested Linux x86-64 packages are Arch opensc 0.27.1-3 and openpace
1.1.4-3. Verify their package signatures and compare extracted files
before launch. The helper also checks the three library hashes and
temporarily selects the PIV-II driver with PIN and file caches disabled.
The caller's guard must return the sole expected reader name before
session creation, credential use and completion. Require the exact
9C certificate before login. The [OpenSC session](../piv_lab/opensc.py)
verifies the ECDSA signature with that leaf key. Altered input must fail.

Never retry a credential, enrollment or lost command automatically.
Stop after any unexpected result. Interrupted enrollment can leave keys
or partial metadata, and interruption during the touch test can leave
touch enabled. Preserve the private state for read-only inspection.
Recovery that changes the card requires a separate decision.
