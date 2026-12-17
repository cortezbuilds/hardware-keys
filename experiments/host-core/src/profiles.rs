// SPDX-License-Identifier: GPL-3.0-only
//! Offline fixtures only. A matching record supplies no hardware evidence.

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Board {
    pub family: &'static str,
    // Non-unique printed markings. A candidate may lack any of them.
    pub pcb_model: Option<&'static str>,
    pub pcb_revision: Option<&'static str>,
    pub module_model: Option<&'static str>,
    pub module_variant: Option<&'static str>,
    pub silicon: &'static str,
    pub flash_mib: u8,
}

const LAB_BOARD: Board = Board {
    family: "esp32s3",
    pcb_model: Some("HW678"),
    pcb_revision: Some("V0.0.0"),
    module_model: Some("XH-S3E"),
    module_variant: Some("N16R8"),
    silicon: "ESP32-S3 v0.2",
    flash_mib: 16,
};

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Evidence {
    Simulation,
    BuildOnly,
}

const RECORD_VERSION: u8 = 2;

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Record {
    pub version: u8,
    pub board: Board,
    pub firmware: &'static str,
    pub application_sha256: Option<&'static str>,
    pub protocol: Option<&'static str>,
    pub transport: Option<&'static str>,
    pub evidence: Evidence,
    pub operations: &'static [&'static str],
}

/// Only this catalog can construct a reviewed selection. Candidates are plain records.
#[derive(Clone, Copy)]
pub struct Profile(Record);

impl Profile {
    pub fn record(self) -> Record {
        self.0
    }

    pub fn allows(self, candidates: &[Record], operation: &str) -> bool {
        self.0.evidence == Evidence::Simulation
            && candidates == [self.0]
            && self.0.operations.contains(&operation)
    }
}

// Reference application pins from device_profiles/adapters/pico.py and docs/recovery-fido.md.
pub const PICO_OPENPGP: Profile = Profile(Record {
    version: RECORD_VERSION,
    board: LAB_BOARD,
    firmware: "pico-openpgp",
    application_sha256: Some("13d12b4ac7e033859f34149a58465db0a7cba910654035eff86372eed978becc"),
    protocol: Some("OpenPGP+PIV"),
    transport: Some("UART+USB-CCID+WebCCID"),
    evidence: Evidence::Simulation,
    operations: &["openpgp", "piv", "touch", "firmware-compare"],
});

pub const PICO_FIDO: Profile = Profile(Record {
    version: RECORD_VERSION,
    board: LAB_BOARD,
    firmware: "pico-fido",
    application_sha256: Some("919e2790fe5d9d1d4f90a5ca10df34e20effafedb47a95835841225128f96d70"),
    protocol: Some("CTAP2"),
    transport: Some("USB-HID"),
    evidence: Evidence::Simulation,
    operations: &["fido2"],
});

// The Phase A build probe has no host application or interfaces.
pub const CANOKEY_CORE: Profile = Profile(Record {
    version: RECORD_VERSION,
    board: LAB_BOARD,
    firmware: "canokey-core",
    application_sha256: None,
    protocol: None,
    transport: None,
    evidence: Evidence::BuildOnly,
    operations: &[],
});

// firmware/oath/expected.json, ck_oath_lab.bin
pub const OATH_LAB: Profile = Profile(Record {
    version: RECORD_VERSION,
    board: LAB_BOARD,
    firmware: "canokey-oath-lab",
    application_sha256: Some("e946a2878411d24a3b88f17349ce8697b83996528fbe163793cb5bcbe65d7d8c"),
    protocol: Some("OATH"),
    transport: Some("UART+USB-CCID"),
    evidence: Evidence::Simulation,
    operations: &["oath-fixtures"],
});

pub const COMBINED_COMPARE: &str = "combined-compare";
pub const COMBINED_OVERVIEW: &str = "combined-overview";

// firmware/bringup/expected.json, ck_platform.bin
pub const COMBINED_LAB: Profile = Profile(Record {
    version: RECORD_VERSION,
    board: LAB_BOARD,
    firmware: "canokey-combined-lab",
    application_sha256: Some("ecc6980bebbeb8fbe2a91038866d117257dfa4e4bd40daebe6fd34276fdeefc7"),
    protocol: Some("OpenPGP+PIV+OATH+CTAP2"),
    transport: Some("UART+USB-CCID+USB-HID"),
    evidence: Evidence::Simulation,
    operations: &[COMBINED_COMPARE, COMBINED_OVERVIEW],
});

pub const CATALOG: [Profile; 5] = [
    PICO_OPENPGP,
    PICO_FIDO,
    CANOKEY_CORE,
    OATH_LAB,
    COMBINED_LAB,
];

/// Catalog query only. Simulated operations require a separate [Profile::allows] check.
pub fn supports(board: &str, firmware: &str, operation: &str) -> bool {
    CATALOG.iter().any(|Profile(record)| {
        record.board.family == board
            && record.firmware == firmware
            && record.operations.contains(&operation)
    })
}
