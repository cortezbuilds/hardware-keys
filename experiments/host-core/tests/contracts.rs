// SPDX-License-Identifier: GPL-3.0-only
#![forbid(unsafe_code)]

mod common;

use common::{HEALTHY, ORIGINAL, restarted};
use host_core::session::{Binding, Mode, Refused, Session, WorkerResult};
use serde::Deserialize;

#[derive(Deserialize)]
struct Cases {
    version: u32,
    signatures: Vec<SignatureCase>,
    capabilities: Vec<CapabilityCase>,
    sessions: Vec<SessionCase>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SignatureCase {
    id: String,
    message: String,
    matches: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CapabilityCase {
    id: String,
    board: String,
    firmware: String,
    operation: String,
    allowed: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SessionCase {
    id: String,
    events: Vec<Event>,
    outcomes: Vec<Outcome>,
}

#[derive(Deserialize, Clone, Copy, Debug)]
#[serde(rename_all = "kebab-case")]
enum Event {
    Select,
    Compare,
    Refresh,
    Cancel,
    Remove,
    Replace,
    InvalidImage,
    Stale,
    ChangedPeer,
}

#[derive(Deserialize, Debug, PartialEq)]
#[serde(rename_all = "lowercase")]
enum Outcome {
    Selected,
    Verified,
    Refused,
}

#[derive(Default)]
struct Fixture {
    session: Session,
    current: Option<Binding>,
}

impl Fixture {
    fn apply(&mut self, event: Event) -> Result<Outcome, Refused> {
        match event {
            Event::Select => {
                self.current = Some(ORIGINAL);
                self.session.select(self.current)?;
                return Ok(Outcome::Selected);
            }
            Event::Remove => self.current = None,
            Event::Replace => {
                self.current = Some(Binding {
                    board: 9,
                    ..ORIGINAL
                })
            }
            _ => {}
        }

        let job = self.session.begin(self.current)?;
        match event {
            Event::Compare => assert_eq!(job.mode(), Mode::Compare),
            Event::Refresh => assert_eq!(job.mode(), Mode::Refresh),
            _ => {}
        }
        let result = match event {
            Event::Cancel => WorkerResult::Cancelled,
            Event::InvalidImage => WorkerResult::InvalidImage,
            _ => {
                let mut stamp = self.current.unwrap();
                if job.mode() == Mode::Compare {
                    stamp = restarted(stamp);
                    self.current = Some(stamp);
                }
                let mut summary = HEALTHY;
                if matches!(event, Event::ChangedPeer) {
                    summary.peer_digest = [2; 32];
                }
                if matches!(event, Event::Stale) {
                    self.session.invalidate();
                }
                WorkerResult::Observed { stamp, summary }
            }
        };
        self.session.finish(job, result, self.current)?;
        Ok(Outcome::Verified)
    }
}

#[test]
fn shared_cases() {
    let cases: Cases =
        serde_json::from_str(include_str!("../../../contracts/host/cases.json")).unwrap();
    assert_eq!(cases.version, 1);
    assert!(!cases.signatures.is_empty());
    assert!(!cases.capabilities.is_empty());
    assert!(!cases.sessions.is_empty());
    for case in cases.signatures {
        assert_eq!(
            host_core::matches_sample(case.message.as_bytes()),
            case.matches,
            "{}",
            case.id
        );
    }
    for case in cases.capabilities {
        assert_eq!(
            host_core::supports(&case.board, &case.firmware, &case.operation),
            case.allowed,
            "{}",
            case.id
        );
    }
    for case in cases.sessions {
        assert!(!case.events.is_empty(), "{}", case.id);
        assert_eq!(case.events.len(), case.outcomes.len(), "{}", case.id);
        let mut fixture = Fixture::default();
        for (index, event) in case.events.into_iter().enumerate() {
            let actual = fixture.apply(event).unwrap_or(Outcome::Refused);
            assert_eq!(
                actual, case.outcomes[index],
                "{} step {index} {event:?}",
                case.id
            );
        }
    }
}
