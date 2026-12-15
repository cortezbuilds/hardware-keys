# N01 · Git signing on the M1 test card

Use the existing ESP32-S3, its **unexpired public certificate** saved from
[M1](../acceptance/README.md) and the confirmed native USB port. Leave the
project signing identity and personal keyrings in their original locations.
This test creates a local Git repository with no remotes. The commit and
annotated tag are disposable and must stay off GitHub.

## Synthetic checks

```sh
python3 -B -m unittest discover -s git_signing -v
```

These fixtures exercise parsing, isolation, operation order and failure
handling without opening a reader or starting a PIN dialog.

## Hardware check

The lead runs the following once from the project checkout. Use the Linux
Python environment from [USB discovery](../usb_checks/README.md) with
PyUSB and pyscard, PC/SC, Git, GnuPG including gpgv and scdaemon, and
`/usr/bin/pinentry-qt`. The board must be the sole PC/SC reader. Set
`native_port` to the confirmed USB topology and `certificate` to the
private path to the armored **public** export. No serial adapter is needed.

```sh
python3 -B -m git_signing --port "$native_port" "$certificate"
```

The runner compares the USB identity, reader, OpenPGP application, retry
counters, card references and three certificate fingerprints before
prompting. Press Enter once when ready for both signatures. Enter the
**board user PIN** only in local pinentry. Cancel any unexpected prompt.
The existing card policy determines whether the second operation needs
another prompt. No provisioning or PIN changes are part of this test.

Expect a single JSON record with gate `N01`, status `pass`, a signature
counter increase of two and an unchanged host. Each operation must advance
the counter by one. Git verifies each signature in a public-only GnuPG home.
The runner also extracts the signed bytes from each object and checks them
with gpgv against the exported keyring. Both checks must identify the
expected signing key. Each altered payload must yield a bad signature.
The annotated tag must point directly to the new commit.

The test isolates Git and GnuPG configuration, stops its signing agent and
removes both temporary homes and the repository on exit. It compares
the M17 host snapshot and the full global Git configuration, including
includes. Only the redacted result belongs in test evidence. On failure,
stop and check the reported phase, card state and retries before another
run. A failed verification can follow a successful hardware signature.
Restore any temporary PC/SC service changes separately.
