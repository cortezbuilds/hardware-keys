// SPDX-License-Identifier: GPL-3.0-only
#![forbid(unsafe_code)]

use std::io::Write;
use std::process::{Command, Stdio};

fn check(args: &[&str], input: &[u8], code: i32) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_host-core"))
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(input).unwrap();
    let output = child.wait_with_output().unwrap();
    assert_eq!(output.status.code(), Some(code));
    assert!(output.stdout.is_empty() && output.stderr.is_empty());
}

#[test]
fn exact_raw_sample_and_limit() {
    let args = &["verify-sample"];
    check(args, b"Room B opens at 19:00.", 0);
    check(args, b"Room B opens at 19:30.", 1);
    check(args, b"Room B opens at 19:00.\n", 1);
    check(args, b"Room B opens at 19:00.\0", 1);
    check(args, b"", 1);
    check(args, &[0xff; 4096], 1);
    check(args, &[0xff; 4097], 2);
}

#[test]
fn require_exactly_one_known_verb() {
    check(&[], b"", 2);
    check(&["--help"], b"", 2);
    check(&["verify-sample", "extra"], b"", 2);
}
