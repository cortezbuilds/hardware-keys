// SPDX-License-Identifier: GPL-3.0-only
use host_core::session::{Binding, Summary};

pub const ORIGINAL: Binding = Binding {
    board: 1,
    port: 2,
    bridge: 3,
    tty: 4,
    native: 5,
    hid: 6,
};

pub fn restarted(before: Binding) -> Binding {
    Binding {
        native: before.native + 1,
        hid: before.hid + 1,
        ..before
    }
}

pub const HEALTHY: Summary = Summary {
    peer_digest: [1; 32],
    pgp_count: 13,
    tries: [3, 3, 3, 8],
    touch: [false; 3],
};
