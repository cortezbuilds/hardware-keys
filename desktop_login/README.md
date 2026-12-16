# N15 · Linux graphical login in a disposable VM

[Issue #32](https://github.com/cortezbuilds/hardware-keys/issues/32) exercises
a real XDM greeter, Linux-PAM, pam-u2f and two temporary local users. The
display runs on Xvfb inside a QEMU/KVM guest. XTest enters the guest's
random passwords, and the session starts twm and a visible X client.
The runner checks the session owner's UID, the window title and a return
to the greeter. It never writes workstation PAM files or enrolls a host
user. Do not copy the [guest stack](guest/pam) into a real login service.

## Login policy

The primary user must satisfy both pam_unix and pam_u2f. The recovery user
has a different password and is the only account with a password-only
path. Both passwords are freshly generated inside each guest. Root is
locked. The test first proves recovery, then tests the primary user.
A successful session ends before device removal. The negative case is a
**new login** with the correct password while the authenticator is absent.
A separate recovery login must still work. This does not test automatic
locking of an existing session, KDE's screen locker or workstation login.

## Prerequisites

Use a trusted x86-64 Arch environment with an unprivileged user, KVM,
Bubblewrap user namespaces and a kernel with initramfs, 8250 serial,
devtmpfs, xHCI, USB HID and hidraw built in. There are no guest module
loads. Use a known-good local kernel and distribution packages you have
verified. The builder executes host tools from those packages. Keep
untrusted inputs out of the package root.

- Python 3.11+, GCC, Linux-PAM headers, GNU cpio and mkinitcpio-busybox.
- QEMU system x86, common files, firmware, SeaBIOS and the USB host
  module. The guest has no disks, network adapters, shared folders,
  monitor or external display.
- XDM and its PAM greeter, Xvfb, xdotool, xmessage, twm, xkbcomp,
  xkeyboard-config, xorg-mkfontscale, xorg-fonts-misc and DejaVu Sans.
- pam-u2f, libfido2 and the utilities and shared libraries selected in
  [image.py](image.py). The default package root is `/`. For a private
  extraction, use `--packages` with its parent of `usr/`. Unpacked
  executables use the system runtime for dependency discovery. QEMU,
  its modules, firmware and mkfontscale must be present in that root.

The [guest-only PAM helper](guest/prompt.c) limits automated PIN entry
to the expected hidden prompt during primary login. It checks the service,
account, password-stage marker, prompt style and exact text. It forwards
the original conversation without reading a response and grants no login.
Version or language changes can cause the fixture to stop. Never install
the helper outside the guest. The runner requires an open prompt marker
and the same visible greeter window before submitting the test PIN.

## No-device check

From the repository root, set `kernel` to the verified kernel path.
Use the normal unprivileged account.

```bash
set -euo pipefail
python3 -B -m unittest discover -s desktop_login -t .
python3 -B -m desktop_login --kernel "$kernel"
```

Expect RECOVERY, DENIED, FALLBACK and PASS in order, followed by a clean
VM exit. This run uses a synthetic mapping with the public P-256 generator.
It never opens a USB device and cannot establish a hardware success.

## Supervised hardware check

Use only the separately authorized, disposable second ESP32-S3 with the
[reference FIDO build](../docs/recovery-fido.md). The test requires its
existing development PIN, verification policy and full retry count.
Do not reset, erase, reflash or enroll a real identity. Record a private
SHA-256 of the known reference USB serial **before** the test. The file
contains only the lower-case hex digest of the ASCII serial without its
sysfs newline. Verify the USB topology and FIDO hidraw interface independently.
Do not generate a binding from an unknown device during a run.

The unprivileged user needs access to the already confirmed USB device
node and FIDO hidraw node. If needed, use a temporary ACL on that one USB
node only. Verify the node, owner, mode and major/minor before granting
access. Physical removal discards the device node. If the run stops
early, remove any temporary access on the original node or unplug the
test device and verify it is absent. Never grant access to an entire bus.

```bash
python3 -B -m desktop_login --kernel "$kernel" --port "$native_port" \
    --hidraw "$fido_interface" --serial-sha256 "$private_binding"
```

1. The host checks a unique reference configuration, exact FIDO and
   keyboard descriptors, topology, current enumeration, serial digest,
   USB and HID node identities. The [launcher](__main__.py) starts QEMU
   in a new namespace with a private device tree and a pre-opened USB
   descriptor. The USB directory is empty. No other board, host input
   device or signing key is passed through. Both interfaces of the test
   board reach the guest. The X server uses a virtual framebuffer.
2. Wait for RECOVERY and REGISTER. In the local terminal, enter the
   disposable FIDO PIN. Press and release BOOT promptly at the board's
   flashing request. Enrollment uses `pamu2fcfg -N` with ES256 and
   presence for an isolated relying party. The mapping stays in guest
   RAM. No discoverable credential is requested.
3. At LOGIN, repeat with the same test PIN and a separate press.
   The guest verifies the manifest, policy and all eight retries around
   the operations. Enter nothing for any unexpected prompt. Never type
   a host or Git signing credential.
4. Only at REMOVE, unplug the second board's native USB cable. Confirm
   removal. The host and guest must both observe absence. The original
   mapping must be intact. Expect DENIED, FALLBACK and PASS followed by
   power-off. A timeout alone cannot establish denial.
5. On a failure, stop. Check device identity and retry counts before any
   new run. Close the VM, confirm driver reattachment or disconnect the
   lab device, and compare the host policy snapshot. Never replay a
   registration or PIN automatically.

The serial protocol accepts fixed milestones and keeps guest output out of
reports. Treat the guest, kernel, QEMU, terminal and host as trusted lab
software. PINs and generated passwords are transient in process memory.
Guest shutdown discards the mapping. It gives no guarantee of memory
erasure or protection from a compromised host. No firmware, VM image,
user mapping or log belongs in Git.

## Evidence on 16 December 2026

The run used a CachyOS x86-64 workstation with kernel 6.18.67 LTS,
KVM, QEMU 11.1.4, XDM 1.1.17, Xvfb 21.1.26, Linux-PAM 1.7.3,
pam-u2f 1.4.0 and libfido2 1.17.0. See the [package notes](../docs/third-party.md).
QEMU, its dependencies and the missing X tools were extracted from
verified Arch packages into a private directory for this test.
The physical run used the same controller with a local operator callback
for the disposable PIN and manual readiness at each press.

| Check | Expected | Observed |
| --- | --- | --- |
| Synthetic mapping, no USB device | Recovery opens, primary denied, recovery reopens | Passed in a fresh guest |
| Physical reference board | Recovery opens before enrollment | Passed |
| Nonresident enrollment | One ES256 mapping with presence and PIN, all eight tries remain | Passed after BOOT |
| Primary XDM login | Correct guest password, hidden PIN prompt, separate BOOT and user-owned desktop | Passed, then logged out with eight tries remaining |
| Native USB removed after logout | Host and guest lose the device, mapping digest unchanged | Passed |
| Same password without the board | Primary login reaches the second factor and fails | Denied, no primary session |
| Fallback with the device still absent | Separate recovery desktop and clean shutdown | Passed |
| Host cleanup | Original PAM policy, Git settings and isolation checks match | Passed, temporary device nodes gone |

An earlier FIDO-only relay timed out during identification. The measured
run uses the isolated USB descriptor path above. A preliminary guest
reported enrollment and stopped before login. Its mapping was discarded.
The old record check counted newline characters. The
[registration utility](https://github.com/Yubico/pam-u2f/blob/pam_u2f-1.4.0/pamu2fcfg/pamu2fcfg.c)
can finish the record without a newline. Both endings are now tested.
The board did not answer a subsequent read-only check. After a full
power cycle, identity and all eight tries matched before a fresh run.
The cause of the transport timeout is unresolved.
