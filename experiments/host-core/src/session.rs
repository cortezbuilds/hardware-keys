// SPDX-License-Identifier: GPL-3.0-only
//! Synthetic combined desktop session. Every number represents a dummy identity.
use std::rc::Rc;

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Binding {
    pub board: u32,
    pub port: u32,
    pub bridge: u32,
    pub tty: u32,
    pub native: u32,
    pub hid: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    Compare,
    Refresh,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Summary {
    pub peer_digest: [u8; 32],
    pub pgp_count: u32,
    /// User, admin, PIV and FIDO retry counts, in that order.
    pub tries: [u8; 4],
    pub touch: [bool; 3],
}

impl Summary {
    fn valid(self) -> bool {
        self.peer_digest != [0; 32]
            && (7..=0xffffff).contains(&self.pgp_count)
            && self.tries == [3, 3, 3, 8]
            && self.touch == [false; 3]
    }
}

/// Only the session owner uses this single-use token. The proof is single-threaded.
///
/// Even a cancelled inspection consumes the token.
/// ```compile_fail,E0382
/// use host_core::session::{Binding, Session, WorkerResult};
///
/// fn cancel_twice(session: &mut Session, binding: Binding) {
///     let job = session.begin(Some(binding)).unwrap();
///     let _ = session.finish(job, WorkerResult::Cancelled, None);
///     let _ = session.finish(job, WorkerResult::Cancelled, None);
/// }
/// ```
pub struct Inspection {
    marker: Rc<()>,
    before: Binding,
    mode: Mode,
}

impl Inspection {
    pub fn mode(&self) -> Mode {
        self.mode
    }

    fn accepts(&self, after: Binding) -> bool {
        let before = self.before;
        match self.mode {
            Mode::Compare => {
                after.board == before.board
                    && after.port == before.port
                    && after.bridge == before.bridge
                    && after.tty == before.tty
                    && after.native != before.native
                    && after.hid != before.hid
            }
            Mode::Refresh => after == before,
        }
    }
}

pub enum WorkerResult {
    Observed { stamp: Binding, summary: Summary },
    Cancelled,
    InvalidImage,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Refused;

#[derive(Default)]
enum State {
    #[default]
    Unselected,
    Ready(Binding, Mode),
    Inspecting(Rc<()>),
}

#[derive(Default)]
pub struct Session {
    state: State,
    reference: Option<Summary>,
}

impl Session {
    /// A pending inspection cannot be adopted by a new observer.
    pub fn ready_mode(&self) -> Option<Mode> {
        match self.state {
            State::Ready(_, mode) => Some(mode),
            State::Inspecting(_) | State::Unselected => None,
        }
    }

    pub fn invalidate(&mut self) {
        self.state = State::Unselected;
    }

    /// A capture is absent if the synthetic target is missing or ambiguous.
    pub fn select(&mut self, capture: Option<Binding>) -> Result<(), Refused> {
        if !matches!(self.state, State::Unselected) {
            return Err(Refused);
        }
        self.state = State::Ready(capture.ok_or(Refused)?, Mode::Compare);
        Ok(())
    }

    pub fn begin(&mut self, capture: Option<Binding>) -> Result<Inspection, Refused> {
        let State::Ready(before, mode) = std::mem::take(&mut self.state) else {
            return Err(Refused);
        };
        if capture != Some(before) {
            return Err(Refused);
        }
        let marker = Rc::new(());
        self.state = State::Inspecting(Rc::clone(&marker));
        Ok(Inspection {
            marker,
            before,
            mode,
        })
    }

    /// Check the worker's observation against an independent current capture.
    pub fn finish(
        &mut self,
        job: Inspection,
        result: WorkerResult,
        current: Option<Binding>,
    ) -> Result<(), Refused> {
        // Retire the selection on every failure, keeping the lifetime reference.
        let State::Inspecting(pending) = std::mem::take(&mut self.state) else {
            return Err(Refused);
        };
        let WorkerResult::Observed { stamp, summary } = result else {
            return Err(Refused);
        };
        if !Rc::ptr_eq(&pending, &job.marker)
            || current != Some(stamp)
            || !job.accepts(stamp)
            || !summary.valid()
            || self.reference.is_some_and(|first| first != summary)
        {
            return Err(Refused);
        }
        self.reference = Some(summary);
        self.state = State::Ready(stamp, Mode::Refresh);
        Ok(())
    }
}
