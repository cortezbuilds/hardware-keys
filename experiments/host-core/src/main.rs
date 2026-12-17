// SPDX-License-Identifier: GPL-3.0-only
#![forbid(unsafe_code)]

use std::io::{self, BufRead, Read};
use std::process::ExitCode;

const LIMIT: usize = 4096;

fn verify(mut input: impl BufRead) -> io::Result<ExitCode> {
    let mut message = Vec::with_capacity(LIMIT);
    input
        .by_ref()
        .take(LIMIT as u64)
        .read_to_end(&mut message)?;
    if message.len() == LIMIT && !input.fill_buf()?.is_empty() {
        return Ok(ExitCode::from(2));
    }
    Ok(if host_core::matches_sample(&message) {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    })
}

fn main() -> ExitCode {
    if !std::env::args_os().skip(1).eq(["verify-sample"]) {
        return ExitCode::from(2);
    }
    verify(io::stdin().lock()).unwrap_or(ExitCode::from(2))
}
