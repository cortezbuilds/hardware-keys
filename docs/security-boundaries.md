# Security boundaries

The Linux preview packages only `hardware_keys` ([package definition](../pyproject.toml)).
The CLI and Qt window pass public sample text to
[`matches_sample`](../hardware_keys/verification.py). It verifies UTF-8 bytes
against a fixed Ed25519 public key and signature. Editing clears the displayed
result. There is no private key, device access, signing or update authority.
[`key_overview.__main__.main`](../key_overview/__main__.py) also takes this
path without arguments. Everything below is source-only or planned.

## Host data flows

Use disposable lab data throughout. The operator selects one board, firmware
and action. [`Profile.adapter` and `supports`](../device_profiles/__init__.py)
define the reviewed pairs. Unknown and build-only pairs have no capabilities.
Keep the project signing token disconnected. Treat paths, serials, reader
names, key fingerprints, handles and their digests as private linkage data.
Enumeration and digest matches establish continuity within a test. They
cannot authenticate a clone.

| Boundary and source | Input and privileged operation | Owner, copies and lifetime |
|---|---|---|
| Pico OpenPGP diagnostics · [`Probe.check`](../device_health/__init__.py), [`middleware`](../usb_checks/middleware.py) | Match port, USB descriptors, serial and address. Raw CCID claims interfaces. The stack path checks one PC/SC reader, ATR and applet ID, then rechecks USB before GnuPG. PC/SC access can activate a host service. | Release claims and card connections. The health probe captures card status in a temporary home with prompts disabled, stops its agent and returns fixed labels, slot and retry summaries. The separate middleware exercise retains a private binding for acceptance. |
| Pico touch · [`Guide`](../key_overview/guide.py), [`_ask_pin`, `apply`](../key_overview/provision.py) | Confirm one reversible role change. Qt pinentry pipes → Python bytes → mutable admin PIN → VERIFY list → exclusive PC/SC. Recheck reader, enumeration, keys, retries and flags after prompting and before PUT. | The worker overwrites the list and PIN buffer, attempts admin logout and checks all flags on a fresh connection after an attempted write. Pinentry can cancel before VERIFY. The guide defers close during work. Authentication can consume a retry. |
| Pico OpenPGP acceptance · [`Session`](../acceptance/session.py) | Agent pinentry owns user and admin PIN changes and verification. A marker records the attempt. Card generation creates signing, decryption and authentication keys. GnuPG and SSH exercise proofs, removal and return. | Card retains private keys. Private home retains stubs and public state across steps. Per-run files contain public exports, allowed signers and signatures. Challenge, plaintext and ciphertext also cross process pipes. |
| Pico PIV · [`board`](../piv_lab/board.py), [`provision`, `challenge`](../piv_lab/flow.py) | Match USB, applet and OpenPGP fingerprints. Check retries and vacancy, authenticate with the lab management key, recheck, generate on card and replace only its matching certificate. | [Issuer](../piv_lab/certificates.py) creates a temporary CA key. Only public DER certificates persist for readback. [FIFO PIN bytes](../piv_lab/__main__.py) become text or a mutable [OpenSC](../piv_lab/opensc.py) buffer cleared after login. OpenSSL checks temporary public proofs. |
| Pico FIDO and recovery · [`Target`](../passkey_lab/target.py), [`_exchange`](../passkey_lab/libfido.py), [`Recovery`](../passkey_lab/recovery.py) | Guard the selected HID node and retries. Hidden terminal input → bytearray → native PIN buffer for nonresident backup registration and assertions. A fresh PIV login grants one expiring enrollment of a distinct backup. | Wrappers clear mutable PIN copies and close native handles. After observed primary loss, a fresh backup proof revokes the primary only in this in-memory service. |
| Browser · [`Lab.begin/finish`](../passkey_lab/rp.py), [`store`](../passkey_lab/browser.py), [`check_store`](../passkey_lab/resident.py) | Loopback HTTP carries WebAuthn challenges and responses. Check origin, presence, user verification, handle, signature and counter policy. Local PIN input obtains a scoped management token outside HTTP. | The relying party consumes pending challenges even on failure and holds public key, IDs and counters in memory. A resident credential survives server shutdown. Require login, confirmation and an exact match for deletion. Discard disposable browser profiles separately. |
| Guest login · [`run`, `send_pin`](../desktop_login/__main__.py), [guest init](../desktop_login/guest/init) | Diskless, isolated QEMU uses a smoke fixture or one bound USB descriptor passed by the host. A hidden PIN crosses stdin and virtual serial into guest shell, registration or the guarded XDM/PAM conversation. | Host clears its bytearray. Guest unsets the variable and owns temporary passwords, hashes and credential mapping. Shut down the VM and discard the initrd. Keep host login policy unchanged. |
| Independent OATH · [`run`](../oath_lab/__main__.py), [`start/finish`](../oath_lab/flow.py) | Match paired ports and private ROM identity digest. Default checks an empty store. Explicit disposable mode sends four public fixtures via APDUs, advances HOTP and checks TOTP. | Host retains the store handle across a confirmed power cut. Match it and inventory before continuing, delete only fixtures and reopen to check emptiness. |
| Combined desktop · [`Target.load/capture`](../device_profiles/adapters/combined.py), [`Session.inspect`](../combined_lab/desktop.py) | Require an initialized fixture, existing ROM binding, paired bridge, native and HID nodes. Explicit comparison restarts it. Guarded refresh reads public state only. No prompts, enrollment, writes or automatic reselection. | A spawned worker sends bounded JSON over a pipe. Session checks the binding stamp and retains the peer reference for the window lifetime, including across cancellation. Qt receives counts and flags. |
| Combined supervised lab · [`workflow`](../combined_lab/workflow.py), [`cards`](../combined_lab/cards.py), [`Ceremony`](../combined_lab/fido.py) | Supervisor owns separate readback and enrollment approval. Caller PIN bytes enter card commands for key generation, certificates, signing, decipher, authentication and temporary touch changes. FIDO tests denial, self-attestation, PIN setup and resident login. | Peers retain public keys, certificates and OATH handle across checks. FIDO clears mutable prompt input after decoding. Rebind and verify peers after power loss. Scope cleanup to the fixtures and confirmed passkey. Card keys and PIN state persist. |

## Process and host cleanup

- [`isolation.begin/finish`](../acceptance/isolation.py) reads selected Git,
  SSH and keyring state into a private baseline digest. Restrict homes and
  files to their owner. Stop only the lab agent, wait for socket removal,
  remove the validated lab home and compare the baseline. This detects
  selected changes. The operator must restore temporary USB permissions,
  PC/SC service and socket state even on failure.
- [`private_service`](../oath_lab/transport.py) and the [combined wrapper](../combined_lab/service.py)
  require an idle host stack. A fresh process selects a private socket before
  library initialization, confines the daemon to one device and tears down
  the card, daemon, environment override and temporary files. Never fall
  back to a host reader. Combined desktop cancellation signals the worker,
  rejects late results and allows reset cleanup. A deadline can force worker
  termination. The supervisor owns the temporary directory.
- Keep driver errors, subprocess streams, APDUs, serial traffic, dumps,
  screenshots and build logs private. Use fixed failure codes and aggregate
  evidence. Disable tracing and core dumps. Buffer clearing, process exit
  and unlinking give no erasure guarantee for immutable strings, pipe copies,
  native libraries, caches or backing storage. Follow [SECURITY.md](../SECURITY.md)
  for private triage.

## Images, readback and persistent state

| Path | Authority and retained data |
|---|---|
| Legacy Pico · [`prep/check.py`](../prep/check.py), [presence](../presence/README.md) | Compare source pins, dependency lock, effective configuration and image map. `identity`, `protections`, `plan` and `verify` evaluate supplied observations. The single full erase is a separately approved destructive step. It leaves eFuses intact. First boot can permanently initialize keys. RAM button and LED trials require separate physical evidence. |
| Pico desktop · [`verify/simulate`](../key_overview/firmware.py), [`compare`](../key_overview/readback.py) | Validate a pinned regular file, header, size and hashes. Program only synthetic RAM. Live comparison pipes private selection data to a child that repeats validation, checks bridge, ROM identity, protections and geometry, hashes three public images and resets. Fixed exit codes return. Require fresh enumeration and the same card. |
| Independent builds · [`build.py`](../firmware/build.py), [OATH builder](../firmware/oath/build_lab.py), [`reproduce.py`](../firmware/bringup/reproduce.py) | Stage [pinned sources](../firmware/sources.json), target patches and components for offline ESP-IDF containers. Phase A discards build-only probe trees. OATH and Batch 4 leave private output trees including binaries and ELF files. Exclude Pico code and the ST USB core. |
| Phase B · [`lab_apdu`](../firmware/oath/main/lab.c), [`lab_storage_init`](../firmware/oath/main/storage.c) | CCID input passes fixture and inventory checks before Core processing. First boot formats only an erased standalone partition. Unencrypted littlefs retains a random handle, records and counters. Reusable deletion tombstones can retain data. |
| Batch 4 · [`compare.verify`](../combined_lab/compare.py), [`layout`](../combined_lab/layout.py) | Desktop ROM reads cover pinned image sectors, padding and public marker. Reset uses the original open bridge. Separate supervised installation checks blank space and privately hashes the reserved standalone OATH region across replacement. Never erase that region. |

The builder owns the compiler, scripts, mounted inputs and output directory.
Check the [compiled dependency set](../firmware/integration/audit.py),
effective flags, map and image hashes against reviewed pins and repeated
builds. Preserve [license boundaries](third-party.md). The preview wheel
adds a launcher and icon under the install prefix. Review its dependency
closure separately before distribution.

Batch 4 [startup and execution](../firmware/bringup/idf/main/main.c) initialize
the entropy source and PSA arena before USB. [`volume_boot`](../firmware/bringup/volume.c)
initializes marked blank storage before enumeration. Subsequent boots validate
the journal, configuration and applet state. Unencrypted flash holds keys,
PIN state, retries, counters and resident records. Secure boot is off and
eFuses are virtual. The marker and journal
provide neither firmware authentication nor whole-image rollback detection.

[`mux_rx`](../firmware/composite/mux.c) routes CCID and CTAPHID into one
[worker mailbox](../firmware/integration/worker/worker.c). Its token owns request
and reply copies. [`presence_dispatch`](../firmware/composite/presence.c)
revokes authorization on reset or interface change and requires a fresh
release, press and release when requested. [`core_dispatch`](../firmware/integration/dispatch.c)
clears local scratch. The worker clears mailbox buffers on release.
`execute` withholds success until `volume_finish`. Cancellation after a
mutation can leave an uncertain outcome. UART reports startup and memory minima.

## Signing, evidence and future Rust work

- [`git_signing.__main__.exercise`](../git_signing/__main__.py) signs disposable
  commit and tag objects in a temporary repository with a matched lab card,
  isolated agent and local pinentry. Check counter increments, Git and
  [independent verification](../git_signing/verify.py) in a public-only
  environment. Keep contributor signing, package approval and boot keys separate.
- Phase C [measurements](combined.md), [storage grants and witness](../firmware/storage/grant.h)
  and [post-quantum fixtures](post-quantum.md) confer no device access.
  [Software GnuPG](../pq_lab/gpg_fixture.py) and [SSH](../pq_lab/ssh_fixture.py)
  use disposable key files. [Xtensa partial links](../firmware/pq/xtensa.py)
  measure resources. Reproducibility, simulation and physical results need
  separate records.
- [`hardening_lab.model`](../hardening_lab/model.py) models Ed25519 manifest
  verification, session-bound intent, inactive-slot readback and version
  transitions. It assumes a separate boot verifier and external witness.
  [QEMU](../firmware/hardening/qemu.py)
  confines synthetic signing keys, flash and fuse images to disposable
  container storage. Encrypted restart remains unresolved. Never install
  the probe. There is no production release or general updater. The
  [alpha plan](alpha.md) still needs signed target metadata, independent
  approval and recovery evidence at the proposed security version.

The [Rust signature verifier](../experiments/host-core/src/main.rs) consumes only
public sample bytes on standard input and returns a fixed exit status.
The [test bridge](../experiments/host-core/test_preview_bridge.py) creates
one child per request with a timeout. Copies in the widget, encoded message,
pipe and Rust buffer contain public text. No PIN, firmware file, credential
or target identifier crosses this boundary.

The separate [Qt simulation](../experiments/host-core/demo.py) starts a
single [session worker](../experiments/host-core/src/bin/host-session.rs)
on first selection. Rust owns the simulated binding, first peer reference
and pending inspection until explicit completion or invalidation. The
[supervisor](../experiments/host-core/qt_session.py) exchanges fixed commands,
sequence numbers and outcomes through private pipes. It discards late
success after cancellation. Invalid replies, process errors, stderr and
timeouts end the session. Closing the window retires the child. No real
image bytes, device identifiers, PINs or credentials enter this protocol.
The demonstration trusts the locally built executable and staging directory.
The staging helper provides no release authentication.

The Linux [fixture watch](../experiments/host-core/src/linux_identity.rs)
borrows a simulated session exclusively during refresh. It reads bounded
metadata from a caller-controlled synthetic tree. Filesystem stamps and HID
names remain private to the watch. Only fixed errors cross the boundary.
A failed check or dropped watch invalidates the session. The fixture must
have no concurrent untrusted writers. Path checks are separate from opens.
No live system tree, device node, reader or serial transport is required.

For future Rust work, keep the preview dependency graph device-free. Give one backend
owner the live handles and a revocable selection tied to the exact operation.
Revalidate after prompts and before I/O. Preserve retry budgets, presence
checks and separate approval for destructive actions. Bound parser, IPC and FFI lengths,
avoid secret cloning, formatting and serialization, and clear owned buffers
on all exits. Use explicit fallible shutdown with drop guards for cleanup.
Test swapped devices, reduced retries, stale replies, cancelled prompts,
partial writes, mismatched readback and cleanup failures with synthetic
inputs. Retire the session on removal or uncertainty. Never replay a
credential operation, select another key or infer rollback from cancellation.
