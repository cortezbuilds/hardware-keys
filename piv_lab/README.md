# N06–N08 · Disposable PIV signing

Run only on the separately approved development board with its original
three M1 OpenPGP keys. The sole PC/SC reader must be the verified Pico
reader. The signing YubiKey is reserved for project Git commits. Never attach
it as a test reader. No helper here enumerates devices through YubiKit.

Use the [combined lab image](build.md) for the OpenSC test. This is a local
interoperability exercise, with factory development credentials, no production
trust and no claim of hardware extraction resistance.

## Offline

Use a private Python environment with the repository's USB, PC/SC and
acceptance dependencies, cryptography and the `yubikit` library from
`yubikey-manager` 5.9.2. The tests inject fake connections, USB and Cryptoki
functions. They require no service, card, key or PIN.

```sh
python -B -m unittest discover -s piv_lab -v
bash piv_lab/kat.sh "$M01_SOURCE/pico-keys-sdk"
```

## Existing-card OpenPGP regression procedure

Use only the M12–M14 operations from [the acceptance implementation](../acceptance/session.py).
**Do not run `acceptance run` on this provisioned board.** That workflow starts
with credential changes and key generation. Here the operator uses the saved
M1 public certificate and new temporary homes. No keys are generated or imported
onto the card.

1. With umask 077 create a fresh temporary work directory. Use
   [sandbox and public_keys](../git_signing/card.py) to parse the original public
   armor in a public-only verifier. Save the returned binary export as
   `public.gpg` in the work directory. The expected fingerprints are ordered
   by signing, decryption and authentication role.
2. Create a second signing home with `sandbox(..., public_only=False)`. Use
   `Card` with that home, the verified port, roles and export. The lab runner
   uses an agent configuration containing `enable-ssh-support`,
   `no-allow-external-cache` and `pinentry-program /usr/bin/false`. Keep
   the isolated environment and reader binding for every subprocess. Use
   `Card.inspect()` to match all three card stubs, full retries and the
   initial counter. Check the three UIFs and require force-signature-PIN off.
3. For this disposable setup the lead uses a private agent connection,
   verifies `SCD SERIALNO` against the bound card and verifies the user
   PIN once with `SCD CHECKPIN` before timing. Use the same isolated
   agent for the operations and do not allow further dialogs. Never
   place PINs on a command line or in an evidence file.
4. Sign a fresh 64-byte challenge with the exact signing fingerprint.
   Use `gpgv` against just `public.gpg`, check the expected VALIDSIG,
   then require BADSIG after appending one byte. Encrypt bytes 0 through
   255 plus 64 random bytes to the exact encryption subkey. Require exact
   plaintext and the expected DECRYPTION_KEY on decryption.
5. Export the exact authentication subkey with `gpg --export-ssh-key`,
   build a one-line allowed-signers file with principal `lab`, and use
   only the isolated agent's SSH socket. Require a single matching
   `ssh-add -L` identity. Sign another random 64-byte challenge with
   `ssh-keygen -Y sign` and namespace `hardware-keys`. Verify with
   `ssh-keygen -Y verify`, the same namespace and the local allowlist.
   No server is involved.
6. Re-run `Card.inspect()` and require exactly one signature-counter
   increment for the suite. For the [no-press trials](../presence/README.md)
   use separate fresh sessions and require zero increments and specific
   refusals instead. Stop only the temporary agent via
   `acceptance.isolation.stop_agent` in cleanup. Discard both homes and
   the fixtures and confirm the M17 baseline.

## Lead-only hardware sequence

Keep the M17 host snapshot active. Start temporary PC/SC only if authorized.
Use a private absolute directory outside version control (0700) and the original
public M1 armor (0600). The certificate must still be valid. Set `port` to
the known native USB topology, `armor` to the armor path and `run` to that
private directory. Keep both board cables connected. Confirm the pre-PIV
OpenPGP baseline with the [M12–M14 checks](#existing-card-openpgp-regression-procedure).

1. Run `python -B -m piv_lab empty "$port" "$armor" "$run"`.
   Every invocation matches the USB serial to the OpenPGP AID and compares
   all three fingerprints before selecting PIV. Only the two specific absent
   responses for slot 9C allow provisioning. An absent certificate alone is
   insufficient. Require a known fresh slot history as well.
2. Run `python -B -m piv_lab provision "$port" "$armor" "$run"` **once**.
   This changes the card. The operation requires a factory management key
   and full user retries. It reserves a new private subdirectory before
   authenticating, checks vacancy again, generates a P-256 key on card with
   PIN always and firmware-default touch, and checks its generated origin,
   policy, and automatically issued certificate. A different key's valid
   chain must fail the local pre-import check. Only then can the matching
   one-day leaf replace that generated certificate. The local CA's private
   key exists in memory only. Persist just the public DER certificates.
   On interruption inspect the slot and the private record. Never delete
   the marker, reset the application, regenerate or overwrite to resume.
3. Run `python -B -m piv_lab inspect "$port" "$armor" "$run"` in a new
   process. Verify exact DER equality, the local profile, signatures and
   validity interval, slot key and UTC expiry. The narrow validation profile
   is for this two-certificate chain only. It never uses the system trust store.
4. For `sign` and `opensc` only, supply the approved disposable **PIV**
   user PIN through a fresh anonymous pipe on file descriptor 3 as ASCII
   digits without a newline. Keep credentials out of arguments, environment,
   disk, logs and chat. The runner never prompts for or retries a credential.
   Use only a trusted local provider. Stop on any unexpected retry count.
   Run `python -B -m piv_lab sign "$port" "$armor" "$run"` for a fresh
   challenge and tamper test. Repeat M12–M14 and compare the original
   OpenPGP identity, keys and counters.
5. For N08 set `module` to the verified absolute path of OpenSC's
   `opensc-pkcs11.so` on Linux. Use a clean process without debugging,
   preload libraries or provider overrides, with the anonymous pipe above
   and a terminal on standard input. Run
   `python -B -m piv_lab opensc "$port" "$armor" "$run" --module "$module"`.
   The private configuration uses the PIV-II driver, disables file and PIN
   caching and leaves the system configuration untouched. Require a single
   token and the exact certificate under [OpenSC ID 02](https://github.com/OpenSC/OpenSC/blob/0.27.1/src/libopensc/pkcs15-piv.c#L526-L533)
   before login. Use ECDSA on the SHA-256 digest, converting the raw
   signature to DER for independent verification. OpenSSL checks the
   original and altered data.
6. Only after verification, remove native USB and leave serial attached.
   Confirm absence before pressing Enter. Require no PC/SC reader, no token
   after a fresh slot count and a device, token or session error on the
   original signing handle. A generic error or a PIN failure is inconclusive.
   Reconnect on the same port, repeat `inspect` and `sign`, and verify
   OpenPGP recovery. Restore temporary access and services and compare
   the host snapshot.

To independently check a fresh exported leaf against just the local CA,
run these commands inside the private `piv-9c` subdirectory. The last check
must fail specifically because the leaf has expired. The CA lasts two days.

```sh
openssl x509 -inform der -in ca.der -out ca.pem
openssl x509 -inform der -in leaf.der -out leaf.pem
openssl verify -x509_strict -no-CApath -no-CAstore -CAfile ca.pem leaf.pem
openssl x509 -in leaf.pem -noout -dates -checkend 0
openssl verify -no-CApath -no-CAstore -CAfile ca.pem -attime "$(( $(date +%s) + 90000 ))" leaf.pem
```
