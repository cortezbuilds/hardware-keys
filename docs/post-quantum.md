# Experimental hybrid and post-quantum evaluation

[Issue #35](https://github.com/cortezbuilds/hardware-keys/issues/35) ·
[Classical baseline](https://github.com/cortezbuilds/hardware-keys/commit/2bc24138f749d7c4887c378f81686e30e2ee8262)

**Keep the combined board on the validated classical profile.** The pinned
implementations exchanged ciphertexts and signatures with OpenSSL on Linux. Both
candidate algorithms exceeded the ESP32-S3 build's individual frame limit.
The ML-DSA-65 signing experiment also exceeded the software crypto arena
and the CTAP response buffer. The measurements rule out enabling these
paths unchanged. A different implementation could have different limits.

No experimental image was installed. No security token, external account
or live network endpoint participated. All latency figures below are
host measurements. Device latency, runtime high-water marks and final
post-quantum firmware size remain unknown.

## Where support exists

[ML-KEM](https://csrc.nist.gov/pubs/fips/203/final) establishes a shared
secret. [ML-DSA](https://csrc.nist.gov/pubs/fips/204/final) signs messages.
A hybrid exchange combines a classical algorithm with a post-quantum algorithm.
Its presence in a client says nothing about which key signs for that client.

| Layer | Evidence and limits |
| --- | --- |
| [Pinned CanoKey Crypto](https://github.com/canokeys/canokey-crypto/tree/265d668d59105586a7c683f4412a4d262a7812be/src) | ML-KEM-512/768 and ML-DSA-44/65 wrappers. All four were cross-compiled. The 768 and 65 variants were also exercised on Linux. |
| [Upstream PIV](https://github.com/canokeys/canokey-core/blob/e8a919b3ccc92316ea5bff0e29797d8593e7e032/include/piv.h#L70-L83) | Configurable vendor extensions default to ML-DSA-65 (E2) and ML-KEM-768 (E3). ML-DSA uses chained short APDUs. The test covers the underlying wrappers. No OpenSC or PKCS#11 extension was exercised. |
| [Upstream CTAP](https://github.com/canokeys/canokey-core/blob/e8a919b3ccc92316ea5bff0e29797d8593e7e032/applets/ctap/ctap.c#L764-L770) | Optional ML-DSA-65 with COSE key type 7 and algorithm −49. This is a standalone signature algorithm. No hybrid dispatch was identified in the pinned applets. |
| [Combined build](../firmware/integration/policy/README.md) | The [source list](../firmware/integration/crypto.cmake) and policy exclude PQ operations. OpenPGP and PIV 9C use P-256. CTAP allows ES256. OATH uses the existing HMAC fixtures. No desktop capability changed. |

## Disposable interoperability results

| Test | Result on Linux x86-64 |
| --- | --- |
| [ML-KEM-768](../pq_lab/interop.c) | Both implementations derived the same 1,184-byte public key from each fresh 64-byte seed. Each side recovered the other's 32-byte shared secret from a 1,088-byte ciphertext. After a bit flip both produced the same replacement secret, distinct from the original. This tests implicit rejection. |
| [ML-DSA-65](../pq_lab/interop.c) | Public keys matched on 32-byte seeds. OpenSSL verified the pinned streaming signatures from a raw message and from its independently constructed μ value. Both deterministic signing paths agreed byte for byte. The pinned native verifier accepted OpenSSL signatures. Both directions rejected a changed message. Aborting a partial stream released its cache entry. |
| [Hybrid TLS 1.3](../pq_lab/hybrid.c) | Two OpenSSL endpoints negotiated exactly X25519 or X25519MLKEM768 over paired memory BIOs. They verified a temporary pinned Ed25519 leaf and exchanged application records in both directions. Two incompatible group pairs failed without fallback. Authentication remained classical. |
| [OpenSSH 10.6p2](../pq_lab/ssh_fixture.py) | A software `ssh-mldsa44-ed25519` SSHSIG verified before and after rejecting altered input. Public and signature payloads measured 1,344 and 2,484 bytes. Binary and armored SSHSIG measured 3,938 and 5,386 bytes. The local KEX list also included `mlkem768x25519-sha256`. No SSH session, agent, Git signing or security key was used. |
| [GnuPG 2.5.24](../pq_lab/gpg_fixture.py) | A one-day software fixture with a `ky768_bp256` subkey recovered all 320 bytes with [PQ encryption required](https://www.gnupg.org/documentation/manuals/gnupg/Compliance-Options.html). The recipient matched the generated encryption subkey. Altered ciphertext failed integrity checking. This tests GnuPG's composite encryption within one implementation. |
| [python-fido2 2.3.0 and cryptography 51.0.1](../pq_lab/cose_fixture.py) | The local server defaults included −49. A synthetic ML-DSA-65 COSE key round-tripped in 1,962 bytes. A signed software assertion with a 70-byte credential ID verified and a changed client hash failed. The reply used 3,448 bytes including status. No HID exchange, device presence, browser or relying party was tested. |

### Host timings and allocation

The optimized run used GCC 16.2.1, OpenSSL 4.1.1 and Python 3.14.
Each row uses 31 samples after a warm-up. Times are elapsed microseconds,
rounded to one decimal. P95 is the 30th sorted sample. Key generation by
the OpenSSL provider and the generation of disposable messages and coins
were outside the timed operations. The two EVP controls sign the same
320-byte messages with pre-generated keys and include signing initialization.

| Host operation | Median µs | P95 µs | Peak wrapper allocation in bytes |
| --- | ---: | ---: | ---: |
| ML-KEM-768 derive public key | 35.5 | 41.2 | 2,400 |
| ML-KEM-768 encapsulate | 36.9 | 42.3 | 0 |
| ML-KEM-768 decapsulate from seed | 77.5 | 84.1 | 2,400 |
| ML-DSA-65 derive public key and hash | 110.7 | 130.8 | 69,794 |
| ML-DSA-65 stream from message | 293.8 | 666.3 | 86,160 |
| ML-DSA-65 stream via μ including SHAKE256 | 299.0 | 744.1 | 86,160 |
| ML-DSA-65 native verify | 94.3 | 114.6 | 62,400 |
| OpenSSL EVP P-256 with SHA-256 | 22.7 | 32.2 | Unmeasured |
| OpenSSL EVP ML-DSA-65 | 172.9 | 421.2 | Unmeasured |

The host shim counts simultaneously live allocation requests through
the wrapper hooks. It checks that all counted allocations are released.
It excludes allocator overhead, OpenSSL allocations, caller buffers,
static storage and stack frames. The signing wrappers regenerate key
material from a seed. The EVP controls use existing provider keys.
Timing differences include those implementation choices and instrumentation.
The results give no constant-time, certification or side-channel assurance.

| TLS group | Median µs | Client bytes | Server bytes |
| --- | ---: | ---: | ---: |
| X25519 | 361.4 | 306 | 575 |
| X25519MLKEM768 | 520.6 | 1,490 | 1,663 |

The paired TLS experiment alternates group order. It times both endpoints
from the first handshake call through server completion, including
certificate verification. Setup, certificate creation, tickets, network
latency and application records are outside the measurement. The hybrid
exchange added exactly 2,272 bytes across the two handshake flights.

## ESP32-S3 compiler evidence

Two independent [offline runs](../firmware/pq/xtensa.py) reproduced all
eight rows under ESP-IDF v5.5 and Xtensa GCC 14.2.0. The script checks
the [Phase C](combined.md) 104-command crypto plan, excludes the weak
random implementation and checks retained entry points, cache size and
call relocations. These are garbage-collected relocatable objects with
unresolved platform hooks. All sizes are bytes.

| Entry points | Text and constants | Extra text alongside ECC | Data | BSS | Two selected frames |
| --- | ---: | ---: | ---: | ---: | ---: |
| Generic short-Weierstrass key generation, signing, ECDH | 47,973 | 0 | 4 | 12 | 192 + 64 |
| ML-KEM-512 | 10,700 | 10,668 | 0 | 0 | 3,744 + 8,320 |
| ML-KEM-768 | 10,848 | 10,816 | 0 | 0 | 5,024 + 13,200 |
| ML-DSA-44 | 14,395 | 14,363 | 0 | 0 | 304 + 4,336 |
| ML-DSA-65 | 14,669 | 14,637 | 0 | 0 | 1,392 + 4,336 |
| CTAP-style ML-DSA-65 streaming | 15,638 | 15,606 | 0 | 6,640 | 1,392 + 4,336 |
| PIV-style ML-DSA-65 μ streaming | 15,646 | 15,614 | 0 | 6,640 | 1,392 + 4,336 |
| PIV-style ML-KEM-768 seed operations | 10,735 | 10,703 | 0 | 0 | 5,024 + 13,200 |

Extra text subtracts the generic ECC object from a link retaining both
sets of roots. It does not predict the final application delta. The
streaming rows each include the same two-slot cache. Do not sum those
rows. The selected frame pairs cover the ECC signing wrapper and its
callee, KEM decapsulation calling re-encryption, or DSA matrix expansion
calling polynomial sampling. Other callers, interrupts and runtime stack
headroom were unmeasured. Both builds reported the same four upstream
unused static declarations for randomized KEM APIs excluded by configuration.

### Why the current board stays classical

1. **Stack.** The [build checks](../firmware/bringup/README.md#resource-limits)
   cap any frame at 4,096 bytes. The selected KEM-768 pair alone uses
   18,224 bytes, with a 13,200-byte callee. Each DSA variant has a
   4,336-byte frame. Even the smaller KEM-512 has an 8,320-byte frame.
   The 32 KiB worker stack does not waive the single-frame limit.
2. **Heap.** Streaming signing reached 86,160 bytes in the Linux
   implementation. A separate trial capped requested payloads at the
   current [32,768-byte arena](../firmware/bringup/idf/main/main.c).
   Allocation was refused and signing failed. A fresh uncapped trial
   verified. This models allocation on Linux. S3 heap usage remains unmeasured.
3. **Transport.** The [dispatcher](../firmware/integration/dispatch.c)
   gathers an entire reply into the [2,048-byte worker output](../firmware/integration/worker/worker.h).
   A 3,309-byte signature alone is 1,261 bytes too large. The measured
   assertion exceeds it by 1,400 bytes. A streaming crypto API still
   encounters this full-response copy.
4. **Storage and policy.** The [volume validator](../firmware/bringup/volume.c)
   requires disabled PIV extension IDs and fixed ECC records. The
   [resident credential check](../firmware/bringup/resident.c) requires
   ES256. Spare flash cannot change either constraint.

Any future prototype would need a separate profile with bounded working
memory, a smaller stack footprint, response streaming through the worker,
a compatible storage format and independent interoperability and recovery
tests. Preserve the existing boards and their keys. No such implementation
is part of this evaluation.

## Reproduce offline

Use the [Phase C inputs](../firmware/combined/README.md#inputs) and cached
ESP-IDF image. For the two baseline builds also prepare
[COMPONENTS](../firmware/oath/README.md#reproduce-the-inputs). Use a
disposable Linux environment with a C compiler, OpenSSL development
headers, Clang sanitizer runtimes, OpenSSH and GnuPG as tested above.
The FIDO fixture requires the indicated Python packages. No keys or
devices are needed. Keep compiler logs local. Run from the repository root.

```bash
set -euo pipefail
umask 077
ulimit -c 0
python3 -B -m unittest firmware.test_pq pq_lab.test_results
python3 -IB pq_lab/run.py "$CORE" "$DEPS"
python3 -IB pq_lab/run.py "$CORE" "$DEPS" --sanitize
python3 -IB pq_lab/ssh_fixture.py
python3 -B -m pq_lab.gpg_fixture
python3 -B pq_lab/cose_fixture.py
shellcheck firmware/pq/xtensa.sh
for pass in 1 2; do
    python3 -B firmware/pq/xtensa.py "$CORE" "$DEPS"
done
```

The host runner stages hash-checked sources using the [existing exporter](../firmware/combined/measure.py).
It accepts only the expected aggregate report and requires both mismatched
TLS pairings and the constrained signing trial to fail. The SSH and GnuPG
fixtures create disposable software keys in private temporary directories.
GnuPG runs with its own home, disabled smart-card daemon and disabled
interactive pinentry. The script checks the selected subkey and the host
baseline and stops its own agent. Use only expendable inputs. Temporary
file deletion provides no secure erasure guarantee.

A missing algorithm or dependency should stop the corresponding check.
Do not accept a fallback, substitute an existing key or relax a resource
limit to make a run pass. If interrupted, check the isolated temporary
directory and its agent before cleanup. Leave normal keyrings and services
alone. Nothing needs to be restored on a board.

### Baseline regression

```bash
set -euo pipefail
umask 077
ulimit -c 0
OUT="$(mktemp -d)/build"
python3 -B firmware/bringup/reproduce.py "$CORE" "$DEPS" "$COMPONENTS" "$OUT"
for tree in one two; do
    python3 -B -m combined_lab.simulate "$OUT/$tree"
done
```

Both clean builds reproduced the [reviewed manifest](../firmware/bringup/expected.json),
including the 316,592-byte application, 106,052 bytes of static DRAM
and 53,504 bytes of IRAM. The application SHA-256 remained
`ecc6980bebbeb8fbe2a91038866d117257dfa4e4bd40daebe6fd34276fdeefc7`.
The four-applet simulations passed in optimized and instrumented modes.
The new host checks passed with AddressSanitizer and UndefinedBehaviorSanitizer.
LeakSanitizer required an untraced test process. Host isolation and global
Git settings matched before and after the fixtures.
