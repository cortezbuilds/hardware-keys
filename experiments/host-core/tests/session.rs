// SPDX-License-Identifier: GPL-3.0-only
#![forbid(unsafe_code)]

mod common;

use common::{HEALTHY, ORIGINAL, restarted};
use host_core::session::{Binding, Mode, Session, Summary, WorkerResult};

fn observed(stamp: Binding) -> WorkerResult {
    WorkerResult::Observed {
        stamp,
        summary: HEALTHY,
    }
}

fn selected() -> Session {
    let mut session = Session::default();
    session.select(Some(ORIGINAL)).unwrap();
    session
}

#[test]
fn missing_or_ambiguous_capture_cannot_select_a_target() {
    let mut session = Session::default();
    assert!(session.select(None).is_err());
    assert!(session.begin(Some(ORIGINAL)).is_err());
}

#[test]
fn comparison_requires_both_new_interfaces_and_the_same_target() {
    let next = restarted(ORIGINAL);
    for stamp in [
        ORIGINAL,
        Binding { board: 9, ..next },
        Binding { port: 9, ..next },
        Binding { bridge: 9, ..next },
        Binding { tty: 9, ..next },
        Binding {
            native: ORIGINAL.native,
            ..next
        },
        Binding {
            hid: ORIGINAL.hid,
            ..next
        },
    ] {
        let mut session = selected();
        let job = session.begin(Some(ORIGINAL)).unwrap();
        assert_eq!(job.mode(), Mode::Compare);
        assert!(session.finish(job, observed(stamp), Some(stamp)).is_err());
        assert!(session.begin(Some(ORIGINAL)).is_err());
    }
}

#[test]
fn current_capture_must_confirm_worker_stamp() {
    let next = restarted(ORIGINAL);
    for current in [None, Some(ORIGINAL), Some(restarted(next))] {
        let mut session = selected();
        let job = session.begin(Some(ORIGINAL)).unwrap();
        assert!(session.finish(job, observed(next), current).is_err());
        assert!(session.begin(Some(next)).is_err());
    }
}

#[test]
fn same_binding_cannot_revive_old_job() {
    let mut session = selected();
    let old = session.begin(Some(ORIGINAL)).unwrap();
    session.invalidate();
    session.select(Some(ORIGINAL)).unwrap();
    let new = session.begin(Some(ORIGINAL)).unwrap();
    let next = restarted(ORIGINAL);
    assert!(session.finish(old, observed(next), Some(next)).is_err());
    assert!(session.finish(new, observed(next), Some(next)).is_err());
}

#[test]
fn foreign_token_retires_pending_inspection_even_for_the_same_binding() {
    let mut other = selected();
    let foreign = other.begin(Some(ORIGINAL)).unwrap();
    let mut session = selected();
    let local = session.begin(Some(ORIGINAL)).unwrap();
    let next = restarted(ORIGINAL);
    assert!(session.finish(foreign, observed(next), Some(next)).is_err());
    assert!(session.finish(local, observed(next), Some(next)).is_err());
}

#[test]
fn refresh_requires_unchanged_binding() {
    let mut session = selected();
    assert!(session.select(Some(ORIGINAL)).is_err());
    let job = session.begin(Some(ORIGINAL)).unwrap();
    let next = restarted(ORIGINAL);
    session.finish(job, observed(next), Some(next)).unwrap();
    let refresh = session.begin(Some(next)).unwrap();
    assert_eq!(refresh.mode(), Mode::Refresh);
    let changed = restarted(next);
    assert!(
        session
            .finish(refresh, observed(changed), Some(changed))
            .is_err()
    );
}

#[test]
fn reject_invalid_summaries_before_establishing_reference() {
    let stamp = restarted(ORIGINAL);
    for summary in [
        Summary {
            peer_digest: [0; 32],
            ..HEALTHY
        },
        Summary {
            pgp_count: 6,
            ..HEALTHY
        },
        Summary {
            pgp_count: 1 << 24,
            ..HEALTHY
        },
        Summary {
            tries: [2, 3, 3, 8],
            ..HEALTHY
        },
        Summary {
            touch: [false, true, false],
            ..HEALTHY
        },
    ] {
        let mut session = selected();
        let job = session.begin(Some(ORIGINAL)).unwrap();
        let reply = WorkerResult::Observed { stamp, summary };
        assert!(session.finish(job, reply, Some(stamp)).is_err());
        assert!(session.begin(Some(stamp)).is_err());
    }
}

#[test]
fn removal_or_replacement_retires_selection_before_worker_start() {
    let replacement = Binding {
        board: 9,
        ..ORIGINAL
    };
    for capture in [None, Some(replacement)] {
        let mut session = selected();
        assert!(session.begin(capture).is_err());
        assert!(session.begin(Some(ORIGINAL)).is_err());
        session.select(Some(ORIGINAL)).unwrap();
        assert_eq!(session.begin(Some(ORIGINAL)).unwrap().mode(), Mode::Compare);
    }
}
