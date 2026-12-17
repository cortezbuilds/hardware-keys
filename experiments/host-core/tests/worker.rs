// SPDX-License-Identifier: GPL-3.0-only
#![forbid(unsafe_code)]

use serde::Deserialize;
use std::io::{BufRead, BufReader, Read, Write};
use std::process::{Child, Command, Stdio};

fn spawn(args: &[&str]) -> Child {
    Command::new(env!("CARGO_BIN_EXE_host-session"))
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap()
}

fn exited(child: Child, code: i32, expected: &str) {
    let output = child.wait_with_output().unwrap();
    assert_eq!(output.status.code(), Some(code));
    assert!(output.stderr.is_empty());
    assert_eq!(output.stdout, expected.as_bytes());
}

fn check(input: &[u8], code: i32, expected: &str) {
    let mut child = spawn(&[]);
    child.stdin.take().unwrap().write_all(input).unwrap();
    exited(child, code, expected);
}

#[derive(Deserialize)]
struct Cases {
    version: u32,
    sessions: Vec<Trace>,
}

#[derive(Deserialize)]
struct Trace {
    id: String,
    events: Vec<String>,
    outcomes: Vec<String>,
}

fn exchange(child: &mut Child, id: u32, verb: &str) -> String {
    writeln!(child.stdin.as_mut().unwrap(), "v1 {id} {verb}").unwrap();
    let mut line = String::new();
    let output = child.stdout.as_mut().unwrap();
    // Leave unexpected trailing bytes available to the next exchange or exit check.
    BufReader::with_capacity(1, output)
        .take(64)
        .read_line(&mut line)
        .unwrap();
    line.strip_prefix(&format!("v1 {id} "))
        .and_then(|status| status.strip_suffix('\n'))
        .unwrap()
        .to_owned()
}

#[test]
fn shared_sessions() {
    let cases: Cases =
        serde_json::from_str(include_str!("../../../contracts/host/cases.json")).unwrap();
    assert_eq!(cases.version, 1);
    assert!(!cases.sessions.is_empty());
    for trace in cases.sessions {
        assert!(!trace.events.is_empty());
        let mut child = spawn(&[]);
        let mut outcomes = Vec::new();
        for (id, event) in (1..).zip(trace.events) {
            let status = exchange(&mut child, id, &event);
            if status == "pending" {
                assert!(matches!(event.as_str(), "compare" | "refresh"));
                outcomes.push(exchange(&mut child, id, "complete"));
            } else {
                assert!(matches!(status.as_str(), "selected" | "refused"));
                outcomes.push(status);
            }
        }
        exited(child, 0, "");
        assert_eq!(outcomes, trace.outcomes, "{}", trace.id);
    }
}

#[test]
fn profile_faults_refuse_before_pending_and_require_reselection() {
    for fault in [
        "ambiguous",
        "wrong-board",
        "wrong-revision",
        "wrong-module",
        "wrong-image",
        "swap-profile",
        "missing-interface",
        "unsupported",
    ] {
        let mut child = spawn(&[]);
        for (id, verb, status) in [
            (1, fault, "refused"),
            (2, "compare", "refused"),
            (3, "select", "selected"),
            (4, fault, "refused"),
            (5, "compare", "refused"),
            (6, "select", "selected"),
            (7, "compare", "pending"),
            (7, "complete", "verified"),
            (8, fault, "refused"),
            (9, "refresh", "refused"),
            (10, "compare", "refused"),
            (11, "select", "selected"),
            (12, "compare", "pending"),
            (12, "complete", "verified"),
            (13, "refresh", "pending"),
            (13, "complete", "verified"),
        ] {
            assert_eq!(exchange(&mut child, id, verb), status, "{fault} step {id}");
        }
        exited(child, 0, "");
    }
}

#[test]
fn interactive_continuations_consume_the_inspection() {
    let mut child = spawn(&[]);
    for (id, verb, status) in [
        (1, "select", "selected"),
        (2, "compare", "pending"),
        (2, "abort", "refused"),
        (3, "compare", "refused"),
        (4, "select", "selected"),
        (5, "compare", "pending"),
        (5, "complete", "verified"),
        (6, "refresh", "pending"),
        (6, "abort", "refused"),
        (7, "refresh", "refused"),
        (8, "select", "selected"),
        (9, "changed-peer", "refused"),
    ] {
        assert_eq!(exchange(&mut child, id, verb), status);
    }
    exited(child, 0, "");
}

#[test]
fn incompatible_events_retire_selection() {
    check(
        b"v1 1 select\nv1 2 refresh\nv1 3 compare\nv1 4 select\nv1 5 select\nv1 6 compare\n",
        0,
        "v1 1 selected\nv1 2 refused\nv1 3 refused\nv1 4 selected\nv1 5 refused\nv1 6 refused\n",
    );
    check(
        b"v1 1 select\nv1 2 changed-peer\nv1 3 select\nv1 4 compare\nv1 4 complete\nv1 5 compare\nv1 6 refresh\n",
        0,
        "v1 1 selected\nv1 2 refused\nv1 3 selected\nv1 4 pending\nv1 4 verified\nv1 5 refused\nv1 6 refused\n",
    );
}

#[test]
fn closed_output_is_a_silent_failure() {
    let mut child = spawn(&[]);
    drop(child.stdout.take());
    child
        .stdin
        .take()
        .unwrap()
        .write_all(b"v1 1 select\n")
        .unwrap();
    exited(child, 2, "");
}

#[test]
fn strict_framing_and_sequence() {
    exited(spawn(&["extra"]), 2, "");
    check(b"", 0, "");
    for request in [
        b"\n".as_slice(),
        b"v1 1 select",
        b"v1 1 select\r\n",
        b"v1 1 select \n",
        b" v1 1 select\n",
        b"v1  1 select\n",
        b"v1 1  select\n",
        b"v1 1\tselect\n",
        b"v1 1 select extra\n",
        b"v1 1 select\0\n",
        b"v1 1 \xff\n",
        b"v1 1 \xc3\xa9\n",
        b"v2 1 select\n",
        b"v1 01 select\n",
        b"v1 +1 select\n",
        b"v1 0 select\n",
        b"v1 2 select\n",
        b"v1 2147483648 select\n",
        b"v1 1 unknown\nv1 1 select\n",
        b"v1 1 unsupported extra\n",
        b"v1 1 wrong-board HW678\n",
        b"v1 1 wrong-revision V0.0.0\n",
        b"v1 1 wrong-module XH-S3E\n",
        b"v1 1 wrong-image\0\n",
        b"v1 1 complete\n",
        b"v1 1 abort\n",
        &[b'x'; 64],
        &[b'x'; 65],
    ] {
        check(request, 2, "");
    }
    check(b"v1 1 select\nv1 1 select\n", 2, "v1 1 selected\n");
    check(b"v1 1 select\nv1 3 compare\n", 2, "v1 1 selected\n");
}

#[test]
fn pending_requires_one_matching_continuation() {
    const START: &str = "v1 1 select\nv1 2 compare\n";
    const PENDING: &str = "v1 1 selected\nv1 2 pending\n";
    for invalid in [
        "",
        "v1 2 complete",
        "v1 2 cancel\n",
        "v1 2 remove\n",
        "v1 2 wrong-board\n",
        "v1 2 wrong-revision\n",
        "v1 2 wrong-module\n",
        "v1 2 swap-profile\n",
        "v1 3 abort\n",
        "v1 1 complete\n",
        "v1 2 compare\n",
        "v1 2 complete\r\n",
    ] {
        check(format!("{START}{invalid}").as_bytes(), 2, PENDING);
    }
    for (verb, status) in [("complete", "verified"), ("abort", "refused")] {
        check(
            format!("{START}v1 2 {verb}\nv1 2 complete\n").as_bytes(),
            2,
            &format!("{PENDING}v1 2 {status}\n"),
        );
    }
}
