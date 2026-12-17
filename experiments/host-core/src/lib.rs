// SPDX-License-Identifier: GPL-3.0-only
#![forbid(unsafe_code)]

use ed25519_dalek::{Signature, VerifyingKey};

/// Capability lookup only. The experiment has no hardware adapters.
pub fn supports(board: &str, firmware: &str, operation: &str) -> bool {
    board == "esp32s3"
        && matches!(
            (firmware, operation),
            (
                "pico-openpgp",
                "openpgp" | "piv" | "touch" | "firmware-compare"
            ) | ("pico-fido", "fido2")
                | ("canokey-oath-lab", "oath-fixtures")
                | (
                    "canokey-combined-lab",
                    "combined-compare" | "combined-overview"
                )
        )
}

// Public example from hardware_keys/verification.py. Only for this demonstration.
const PUBLIC_KEY: [u8; 32] = [
    0x37, 0x83, 0x77, 0x5d, 0x1b, 0x31, 0x35, 0x03, 0x12, 0x5c, 0x79, 0x79, 0x4e, 0xa4, 0x1f, 0xb6,
    0x83, 0x3c, 0x53, 0xf2, 0x56, 0x45, 0x6c, 0xb1, 0x42, 0x10, 0x36, 0xfa, 0x12, 0xe0, 0x5d, 0x21,
];
const SIGNATURE: [u8; 64] = [
    0x08, 0x4e, 0x27, 0xec, 0x5f, 0x62, 0xf9, 0x72, 0xf8, 0x2f, 0x1f, 0xdc, 0x58, 0xf6, 0xcc, 0x0b,
    0xb7, 0x74, 0xab, 0xbd, 0x91, 0xba, 0x1a, 0x5f, 0x87, 0x0b, 0x54, 0xc7, 0x82, 0x09, 0xe7, 0x7e,
    0x6f, 0x0d, 0xd2, 0x8c, 0xde, 0xca, 0x83, 0xcb, 0x82, 0x9b, 0xa2, 0xe5, 0x70, 0xb3, 0x78, 0x0a,
    0x5b, 0xcb, 0xe7, 0xda, 0x33, 0xd7, 0x8e, 0x68, 0x32, 0x1a, 0xdb, 0x6f, 0x57, 0x38, 0xf2, 0x06,
];

/// Check the detached sample signature over the input bytes exactly as supplied.
pub fn matches_sample(message: &[u8]) -> bool {
    VerifyingKey::from_bytes(&PUBLIC_KEY).is_ok_and(|key| {
        key.verify_strict(message, &Signature::from_bytes(&SIGNATURE))
            .is_ok()
    })
}

#[cfg(target_os = "linux")]
pub mod linux_identity;
pub mod session;

#[test]
fn capabilities_are_scoped_to_reviewed_pairs() {
    let profiles: &[(&str, &[&str])] = &[
        (
            "pico-openpgp",
            &["openpgp", "piv", "touch", "firmware-compare"],
        ),
        ("pico-fido", &["fido2"]),
        ("canokey-oath-lab", &["oath-fixtures"]),
        (
            "canokey-combined-lab",
            &["combined-overview", "combined-compare"],
        ),
        ("canokey-core", &[]),
        ("unknown", &[]),
    ];
    for &(firmware, allowed) in profiles {
        for &(_, operations) in profiles {
            for &operation in operations {
                assert_eq!(
                    supports("esp32s3", firmware, operation),
                    allowed.contains(&operation)
                );
                assert!(!supports("other", firmware, operation));
            }
        }
        assert!(!supports("esp32s3", firmware, "flash"));
    }
}
