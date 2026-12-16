# Integration algorithm and command policy

This profile is for a disposable native simulation and a build-only
ESP32-S3 candidate. Apply [core.patch](core.patch) only to the pinned,
staged CanoKey Core and canokey-crypto sources after the Phase B counter
fix. The patch uses zero context and depends on exact source checks.
Original files and modifications retain Apache-2.0. The independent
host fixture is MPL-2.0.

## Supported paths

| Applet | Algorithms | Commands and limits |
| --- | --- | --- |
| OpenPGP | P-256 ECDSA for signing and internal authentication, P-256 ECDH for decipher | Select and read data, PIN verification and change, protected data updates including key metadata and touch policy, generate and read public keys, PSO, internal authentication and challenge. Algorithm attributes are fixed. |
| PIV | P-256 ECDSA in 9C, AES-192 management authentication in 9B | Selection, PIN verification and change, read data, write the 9C certificate, management authentication and key change, generate 9C, sign a 32-byte digest, read PIN and slot metadata, version, serial and random data. Each signature consumes a PIN verification. |
| FIDO | ES256 credentials, P-256 key agreement for client PIN protocols 1 and 2, SHA-256, HMAC and AES | GetInfo, MakeCredential, GetAssertion and continuation, ClientPIN, CredentialManagement and Selection. Only credProtect is advertised. The private USB AID uses the same restricted CTAP dispatcher as HID. |
| OATH | HMAC with SHA-1, SHA-256 or SHA-512 for the public HOTP and TOTP fixtures | Select, list, put, calculate, calculate all, send remaining, delete, set code and validate. The vendor OTP shortcut, rename and default slot are disabled. |

The applet router rejects the Admin AID. Private key import, optional
curves, RSA, SM2, ML-KEM, ML-DSA, PIV attestation and extension commands,
external reset commands, CTAP configuration and large blobs have no
supported dispatch path. CTAP advertises USB and uses an all-zero
simulation AAGUID. The CTAP configuration page still reserves upstream
SM2 identifier fields for the install marker. Shared workspace types
and reset routines retain upstream storage layouts. Neither a reserved
field nor clearing a workspace enables a cryptographic operation.
Optional algorithms remain a separate evaluation under #35.

## Evidence and limits

[test_policy.c](test_policy.c) reuses the Phase C selection fixture and
Core's actual APDU router. It checks all 255 unsupported PIV algorithm
bytes on generation and authentication, a management challenge on the
synthetic installation, per-signature PIN consumption, three OpenPGP
key roles and ECDH agreement with a temporary peer. The host verifies
PIV, OpenPGP and ES256 signatures and requires rejection of modified
digests. It parses the streamed GetInfo map, checks the ES256 credential
handle and rejects an altered algorithm, disabled commands and unsupported
backend requests. Administrators can enable and disable touch on all three
OpenPGP slots. A request for permanent touch fails without changing the
stored policy. The tests read back all three settings. MakeCredential
accepts `credProtect`. Both extension parsers reject six disabled names.
The existing public OATH vectors run afterwards.

These checks do not provision an attestation credential, register a
passkey, issue a PIV certificate or exercise a physical PIN prompt,
OpenSC, GnuPG, browser, USB device or button. CTAP credential creation
and assertion over a real transport still need provisioning and
end-to-end testing. Internal install and reset helpers remain available
to the synthetic storage fixture. A successful build grants no permission
to install the candidate, expose it to a host or migrate an existing store.
