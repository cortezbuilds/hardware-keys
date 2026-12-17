// SPDX-License-Identifier: GPL-3.0-only
#![forbid(unsafe_code)]

use host_core::profiles::{COMBINED_COMPARE, COMBINED_LAB, COMBINED_OVERVIEW, OATH_LAB, Record};
use host_core::session::{Binding, Inspection, Mode, Refused, Session, Summary, WorkerResult};
use std::io::{self, BufRead, ErrorKind, Read, Write};
use std::process::ExitCode;

const ORIGINAL: Binding = Binding {
    board: 1,
    port: 2,
    bridge: 3,
    tty: 4,
    native: 5,
    hid: 6,
};

#[derive(Default)]
struct Worker {
    session: Session,
    current: Option<Binding>,
    has_reference: bool,
}

impl Worker {
    fn select(&mut self, candidates: &[Record]) -> Result<(), Refused> {
        if !COMBINED_LAB.allows(candidates, COMBINED_COMPARE) {
            return Err(Refused);
        }
        self.current = Some(ORIGINAL);
        self.session.select(self.current)
    }

    fn begin(&mut self, verb: &str) -> Result<Inspection, Refused> {
        match verb {
            "remove" => self.current = None,
            "replace" => {
                self.current = Some(Binding {
                    board: 9,
                    ..ORIGINAL
                })
            }
            _ => {}
        }
        let mode = self.session.ready_mode().ok_or(Refused)?;
        let operation = match (verb, mode) {
            ("compare", Mode::Refresh) | ("refresh", Mode::Compare) => return Err(Refused),
            ("unsupported", _) => "flash",
            (_, Mode::Compare) => COMBINED_COMPARE,
            (_, Mode::Refresh) => COMBINED_OVERVIEW,
        };
        let mut candidate = COMBINED_LAB.record();
        match verb {
            "wrong-board" => candidate.board.pcb_model = Some("HW679"),
            "wrong-revision" => candidate.board.pcb_revision = Some("V0.0.1"),
            "wrong-module" => candidate.board.module_model = Some("ESP32-S3-WROOM-1"),
            "wrong-image" => candidate.application_sha256 = OATH_LAB.record().application_sha256,
            "swap-profile" => candidate = OATH_LAB.record(),
            // Only UART and CCID remain after HID disappears.
            "missing-interface" => candidate.transport = OATH_LAB.record().transport,
            _ => {}
        }
        if !COMBINED_LAB.allows(&[candidate], operation) {
            return Err(Refused);
        }
        self.session.begin(self.current)
    }

    fn finish(&mut self, job: Inspection, verb: &str) -> Result<(), Refused> {
        let result = match verb {
            "cancel" | "abort" => WorkerResult::Cancelled,
            "invalid-image" => WorkerResult::InvalidImage,
            "complete" | "stale" | "changed-peer" => {
                // A changed peer needs a prior observation to compare against.
                if verb == "changed-peer" && !self.has_reference {
                    return Err(Refused);
                }
                let mut stamp = self.current.ok_or(Refused)?;
                if job.mode() == Mode::Compare {
                    stamp.native += 1;
                    stamp.hid += 1;
                    self.current = Some(stamp);
                }
                if verb == "stale" {
                    self.session.invalidate();
                }
                let summary = Summary {
                    peer_digest: if verb == "changed-peer" {
                        [2; 32]
                    } else {
                        [1; 32]
                    },
                    pgp_count: 13,
                    tries: [3, 3, 3, 8],
                    touch: [false; 3],
                };
                WorkerResult::Observed { stamp, summary }
            }
            _ => return Err(Refused),
        };
        self.session.finish(job, result, self.current)?;
        self.has_reference = true;
        Ok(())
    }
}

fn request(input: &mut impl BufRead, id: u32) -> io::Result<Option<String>> {
    let mut line = String::new();
    if input.take(64).read_line(&mut line)? == 0 {
        return Ok(None);
    }
    let verb = line
        .strip_prefix(&format!("v1 {id} "))
        .and_then(|s| s.strip_suffix('\n'))
        .ok_or(ErrorKind::InvalidData)?;
    if id > i32::MAX as u32 || !verb.is_ascii() {
        return Err(ErrorKind::InvalidData.into());
    }
    Ok(Some(verb.to_owned()))
}

fn reply(output: &mut impl Write, id: u32, status: &str) -> io::Result<()> {
    writeln!(output, "v1 {id} {status}")?;
    output.flush()
}

fn run(mut input: impl BufRead, mut output: impl Write) -> io::Result<()> {
    let mut worker = Worker::default();
    let mut id = 1;
    while let Some(verb) = request(&mut input, id)? {
        let result = match verb.as_str() {
            "select" => worker.select(&[COMBINED_LAB.record()]).map(|_| "selected"),
            "ambiguous" => worker
                .select(&[COMBINED_LAB.record(); 2])
                .map(|_| "selected"),
            "compare" | "refresh" | "wrong-board" | "wrong-revision" | "wrong-module"
            | "wrong-image" | "swap-profile" | "missing-interface" | "unsupported" => {
                match worker.begin(&verb) {
                    Ok(job) => {
                        reply(&mut output, id, "pending")?;
                        let next = request(&mut input, id)?.ok_or(ErrorKind::UnexpectedEof)?;
                        if !matches!(next.as_str(), "complete" | "abort") {
                            return Err(ErrorKind::InvalidData.into());
                        }
                        worker.finish(job, &next).map(|_| "verified")
                    }
                    Err(e) => Err(e),
                }
            }
            "cancel" | "remove" | "replace" | "invalid-image" | "stale" | "changed-peer" => worker
                .begin(&verb)
                .and_then(|job| worker.finish(job, &verb))
                .map(|_| "verified"),
            _ => return Err(ErrorKind::InvalidData.into()),
        };
        let status = result.unwrap_or_else(|_| {
            worker.session.invalidate();
            "refused"
        });
        reply(&mut output, id, status)?;
        id += 1;
    }
    Ok(())
}

fn main() -> ExitCode {
    if std::env::args_os().len() == 1 && run(io::stdin().lock(), io::stdout().lock()).is_ok() {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(2)
    }
}

#[test]
fn request_bounds() {
    let mut last = b"v1 2147483647 select\n".as_slice();
    assert_eq!(
        request(&mut last, 2_147_483_647).unwrap().as_deref(),
        Some("select")
    );
    let mut overflow = b"v1 2147483648 select\n".as_slice();
    assert!(request(&mut overflow, 2_147_483_648).is_err());
    let mut oversized = [b'x'; 65].as_slice();
    assert!(request(&mut oversized, 1).is_err());
    assert_eq!(oversized.len(), 1);
}
