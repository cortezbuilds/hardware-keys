// SPDX-License-Identifier: GPL-3.0-only
//! A fixed, offline walk through the same fixture used by the session tests.
#![forbid(unsafe_code)]

#[path = "../tests/common/mod.rs"]
mod common;

use common::{HEALTHY, ORIGINAL, restarted};
use host_core::session::{Binding, Mode, Refused, Session, WorkerResult};
use host_core::{matches_sample, supports};

fn inspect(session: &mut Session, before: Binding) -> Result<Binding, Refused> {
    let job = session.begin(Some(before))?;
    let (operation, after) = match job.mode() {
        Mode::Compare => ("combined-compare", restarted(before)),
        Mode::Refresh => ("combined-overview", before),
    };
    if !supports("esp32s3", "canokey-combined-lab", operation) {
        session.invalidate();
        return Err(Refused);
    }
    let observation = WorkerResult::Observed {
        stamp: after,
        summary: HEALTHY,
    };
    session.finish(job, observation, Some(after))?;
    Ok(after)
}

fn main() -> Result<(), Refused> {
    assert!(matches_sample(b"Room B opens at 19:00."));
    assert!(!matches_sample(b"Room B opens at 19:30."));
    println!("Public signature matched the original and rejected the edit.");

    let mut session = Session::default();
    assert!(!supports("esp32s3", "canokey-core", "combined-compare"));
    session.select(Some(ORIGINAL))?;
    let verified = inspect(&mut session, ORIGINAL)?;
    assert!(verified == restarted(ORIGINAL));
    assert!(inspect(&mut session, verified)? == verified);
    println!("Simulation passed selection, comparison and refresh.");

    let replacement = Binding {
        board: 9,
        ..verified
    };
    assert!(session.begin(Some(replacement)).is_err());
    assert!(session.begin(Some(verified)).is_err());
    println!("Replacement refused. Returning the original still requires selection.");
    Ok(())
}
