# OATH storage on separate devices

From the repository root, use the [Phase B native prerequisites](../../oath/README.md#verify-offline)
and the pinned Core checkout. No USB device or container is needed.

```bash
python3 -B firmware/combined/storage/check.py "$CORE"
ASAN_OPTIONS=detect_leaks=0 CC=clang python3 -B firmware/combined/storage/check.py --sanitize "$CORE"
```

[The runner](check.py) compiles the unchanged [Phase B simulator](../../oath/tests/native.py).
Each process inherits one anonymous 1 MiB flash image. A fresh process loses
the applet's RAM and filesystem caches. Only completed writes survive in
this experiment. [The fixture helper](fixture.c) links the same littlefs
objects in a separate executable. It has no card command handler.

- The real OATH applet runs [both N14 stages](../../../oath_lab/flow.py).
  Three TOTP fixtures cover SHA-1, SHA-256 and SHA-512, published times,
  rollover and rollback. HOTP runs counters 0–4, then 5–9 after a cold
  restart. Named deletes leave an empty inventory on the next boot.
- Between stages, the helper removes one OpenPGP marker on a second
  filesystem and a FIDO marker on a third. Remounts verify both removals
  and the surviving PIV marker. Byte comparisons check the untouched
  images after each change and both peers across OATH operations.
- On a **copy** of the populated OATH image the helper adds a regular
  `ctap_dc` file. It remounts and checks both files. The Phase B simulator
  must reject startup and leave every byte unchanged. Its
  [root check](../../oath/main/storage.c) forbids sharing this volume.

The runner reports allocated littlefs bytes and logical OATH file length.
Four 141-byte records occupy 564 bytes even after deletion. Zero-length
names mark reusable slots. Empty inventory gives no assurance of erasure.

The peers use one-byte markers and real filesystem operations. Their
removal models a scoped reset. The experiment exercises no peer applet,
combined firmware, host routing, concurrent USB traffic, physical power
loss or interrupted writes. Separation comes from distinct memory files.
