# Disposable OpenPGP acceptance

Only the lead runs hardware steps. Use Linux, Python 3.10+, GnuPG 2.4+ with
a working local pinentry, OpenSSH with SSHSIG support and the M08 PC/SC
environment. The YubiKey stays outside this flow. The sole PC/SC reader
must be the approved board. Leave the host's HOME, GNUPGHOME and SSH agent
environment unchanged. Use the same checkout and host account throughout.

## Synthetic checks

```sh
python3 -B -m unittest discover -s acceptance -v
```

These tests model GnuPG responses, USB transitions, temporary files and
agent failures. They perform no device operations. A green suite never
establishes that a PIN, card, key or power cycle worked.

## One hardware run

Before M01, allocate a new lab directory and snapshot the existing Git
identity, signing settings, SSH configuration and keyrings. The baseline
contains an aggregate digest and a directory binding. Keep it private.
Use the shell variable only in the current shell.

```sh
lab=/tmp/keys-m1-$(python3 -c 'import secrets; print(secrets.token_hex(8))')
python3 -B -m acceptance begin "$lab"
```

Stop on failure. Complete M01 through M09 in order. Pass
`--home "$lab/gnupg"` to **both** USB phases with the confirmed native
port. M07 records its private topology and serial digest under the lab
root. M09 creates the isolated home, pins the PC/SC reader and records a
digest of the full OpenPGP AID. Leave the successful M09 home in place.

Only after M09 passes on the freshly flashed disposable board, run the
following once. This command **changes both card PINs and creates three
keys**. Know the current disposable PINs before starting. Never enter
them in a shell, log or chat. Cancel on any unexpected prompt.

```sh
python3 -B -m acceptance run "$lab" --pinentry-qt --step
```

`--pinentry-qt` selects only the executable `/usr/bin/pinentry-qt`.
Omit it to use the GnuPG installation's own pinentry. Before changing
a PIN the harness checks the M09 configuration and helper, stops the
isolated agent and sets `no-allow-external-cache` in that private home.
The first local dialog is a [non-secret confirmation](https://github.com/gpg/gnupg/blob/gnupg-2.5.24/agent/command.c#L2207-L2249).
It must succeed before the single-use marker is created. If the dialog
is missing or canceled, stop and inspect the configuration.

With `--step`, use an interactive terminal. Press **Enter only** when
ready for each operation. Each pause is untimed. The command or USB
timeout starts after readiness. Other keys cancel the run. Enter PINs
only in protected local pinentry. Without `--step`, ordinary operations
proceed without terminal pauses. PIN prompts and the power-off confirmation
still require the operator.

* M10 requires the original USB binding, one approved reader, the same
  OpenPGP application, no prior keys, a zero signature count and exactly
  3 user, 0 reset and 3 admin retries. In local pinentry, set a distinct
  administrator PIN first and then a user PIN. This order avoids the
  [optional PIN synchronization behavior](https://github.com/polhenarejos/pico-openpgp/blob/9b232765dc32859ff5ba59856aa13562be18e51c/src/openpgp/cmd_change_pin.c).
  Verify each new PIN after restarting the isolated agent. No PIN values
  pass through the harness.
* M11 uses GnuPG's card generation dialog with a one-day dummy identity.
  [GnuPG 2.5.24 skips the first card-edit argument](https://github.com/gpg/gnupg/blob/gnupg-2.5.24/g10/gpg.c#L5204-L5211),
  so a read-only `list` precedes `admin on`. The runner requires both a clean
  exit and `KEY_CREATED`. It declines off-card backup and stops on replacement
  or unknown input requests. The [GnuPG card dialog](https://github.com/gpg/gnupg/blob/master/g10/card-util.c)
  can vary by version. The three role fingerprints must correspond to
  token-backed stubs in the isolated keyring. Extra local private key files
  and backups fail the check. Only algorithm labels are reported.
* M12 verifies a detached signature with gpgv and an exported public keyring,
  then requires an explicit bad signature on modified data. M13 compares all
  bytes and checks the decryption key. M14 signs and verifies a fresh local
  SSH challenge against the exported authentication key using only the
  isolated agent socket. No login, network service or account is involved.
* At M15 unplug only native USB when prompted. Wait for failures of all
  three operations and the reconnection prompt. Reconnect to the same port.
  Each negative test requires native USB absent, the serial bridge present,
  no PC/SC readers and an explicit no-device result from the isolated
  scdaemon before and after the operation. [GnuPG can ask for insertion](https://github.com/gpg/gnupg/blob/gnupg-2.5.24/agent/findkey.c#L1240-L1260).
  With prompts disabled, the runner accepts error 85 only for the selected
  signing key after signing began, with a matching signing failure, exit 2
  and no output. Recovery must still pass all three operations. Timeouts
  or unidentified errors are inconclusive and stop the run.
* At M16 remove **both** serial and native USB cables when prompted.
  Confirm both are disconnected and the board has no other power source.
  Acknowledge this by pressing Enter in step mode or accepting the local
  confirmation otherwise. Leave both out until prompted, then reconnect
  to the original ports. Linux must observe both paths absent
  together. After both reconnections all three fingerprints must match and
  M12–M14 must work again.

At completion **or after a stopped run**, close the lab once the lead has
reviewed the sanitized results. This kills the isolated agents and removes
the lab's temporary GnuPG home, public material, recovery certificate and
bindings. On-card changes persist. The final host comparison runs even
when a gate was blocked and does not by itself establish milestone success.

```sh
python3 -B -m acceptance finish "$lab"
```

Stdout contains JSON lines with gate, mode, status and sanitized evidence.
M17's baseline and cleanup records are separate. Do not publish files from
the lab directory. On failure, retain the first error and any separate
`cleanup_error`, stop and investigate. A shutdown timeout cannot establish
the outcome of an earlier PIN operation.
The PIN stage creates a single-use marker before its first change. After a
partial change or failed generation, inspect the card and retry counters
locally under the lead's supervision. Never rerun provisioning, erase the
board or guess a PIN to recover. For a failed cleanup check the isolated
agent and baseline discrepancy before attempting cleanup again.
