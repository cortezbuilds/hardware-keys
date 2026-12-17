// SPDX-License-Identifier: GPL-3.0-only
#![forbid(unsafe_code)]

use host_core::profiles::{CATALOG, COMBINED_LAB, Evidence, OATH_LAB, PICO_FIDO, Record};

#[test]
fn only_the_selected_profile_grants_its_own_operations() {
    for selected in CATALOG {
        let expected = selected.record();
        assert_eq!(expected.version, 1);
        assert_eq!(expected.board.family, "esp32s3");
        assert_eq!(expected.board.revision, "synthetic-v1");
        assert_eq!(expected.board.silicon, "ESP32-S3 v0.2");
        assert_eq!(expected.board.flash_mib, 16);
        if expected.firmware == "canokey-core" {
            assert!(expected.evidence == Evidence::BuildOnly);
            assert!(expected.application_sha256.is_none());
            assert!(expected.operations.is_empty());
        } else {
            assert!(expected.evidence == Evidence::Simulation);
            assert_eq!(expected.application_sha256.unwrap().len(), 64);
            assert!(expected.protocol.is_some() && expected.transport.is_some());
            assert!(!expected.operations.is_empty());
        }
        for candidate in CATALOG.map(|p| p.record()) {
            for &operation in candidate.operations.iter().chain(expected.operations) {
                assert_eq!(
                    selected.allows(&[candidate], operation),
                    candidate == expected
                );
            }
        }
        assert!(!selected.allows(&[expected], "flash"));
    }
}

#[test]
fn combined_requires_one_unchanged_record() {
    let original = COMBINED_LAB.record();
    let changes: &[fn(&mut Record)] = &[
        |r| r.version = 2,
        |r| r.board.family = "rp2350",
        |r| r.board.revision = "synthetic-v2",
        |r| r.board.silicon = "unknown",
        |r| r.board.flash_mib = 4,
        |r| r.firmware = "canokey-combined",
        |r| r.application_sha256 = None,
        |r| r.application_sha256 = OATH_LAB.record().application_sha256,
        |r| r.protocol = None,
        |r| r.protocol = PICO_FIDO.record().protocol,
        |r| r.transport = None,
        |r| r.transport = OATH_LAB.record().transport,
        |r| r.evidence = Evidence::BuildOnly,
        |r| r.operations = &[],
        |r| r.operations = &["combined-compare", "combined-overview", "flash"],
    ];
    for &operation in original.operations {
        assert!(!COMBINED_LAB.allows(&[], operation));
        assert!(!COMBINED_LAB.allows(&[original; 2], operation));
        assert!(!COMBINED_LAB.allows(&[original, OATH_LAB.record()], operation));
        for change in changes {
            let mut candidate = original;
            change(&mut candidate);
            assert!(!COMBINED_LAB.allows(&[candidate], operation));
            assert!(!COMBINED_LAB.allows(&[candidate], "flash"));
        }
    }
}
