// SPDX-License-Identifier: Apache-2.0 OR MIT

#![allow(clippy::must_use_candidate)]

use std::{
    process::{Command, ExitStatus, Output},
    string::String,
};

use crate::process::output;

pub trait CommandTestExt {
    fn assert_success(&mut self) -> AssertOutput;
    fn assert_success_with_input(&mut self, input: impl AsRef<[u8]>) -> AssertOutput;
    fn assert_failure(&mut self) -> AssertOutput;
    fn assert_failure_with_input(&mut self, input: impl AsRef<[u8]>) -> AssertOutput;
}
impl CommandTestExt for Command {
    #[track_caller]
    fn assert_success(&mut self) -> AssertOutput {
        assert_output(output(self, None), true)
    }
    #[track_caller]
    fn assert_success_with_input(&mut self, input: impl AsRef<[u8]>) -> AssertOutput {
        assert_output(output(self, Some(input.as_ref())), true)
    }
    #[track_caller]
    fn assert_failure(&mut self) -> AssertOutput {
        assert_output(output(self, None), false)
    }
    #[track_caller]
    fn assert_failure_with_input(&mut self, input: impl AsRef<[u8]>) -> AssertOutput {
        assert_output(output(self, Some(input.as_ref())), false)
    }
}

pub struct AssertOutput {
    pub stdout: String,
    pub stderr: String,
    pub status: ExitStatus,
}

fn line_separated(lines: &str) -> impl Iterator<Item = &'_ str> {
    lines.lines().map(str::trim).filter(|line| !line.is_empty())
}

impl From<Output> for AssertOutput {
    fn from(output: Output) -> Self {
        Self {
            stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
            status: output.status,
        }
    }
}

#[track_caller]
fn assert_output(output: Output, success: bool) -> AssertOutput {
    let output = AssertOutput::from(output);
    if success {
        if !output.status.success() {
            panic!(
                "assertion failed: `self.status.success()`:\n\nSTDOUT:\n{0}\n{1}\n{0}\n\nSTDERR:\n{0}\n{2}\n{0}\n",
                "-".repeat(60),
                output.stdout,
                output.stderr,
            );
        }
    } else if output.status.success() {
        panic!(
            "assertion failed: `!self.status.success()`:\n\nSTDOUT:\n{0}\n{1}\n{0}\n\nSTDERR:\n{0}\n{2}\n{0}\n",
            "-".repeat(60),
            output.stdout,
            output.stderr,
        );
    }
    output
}

impl AssertOutput {
    #[track_caller]
    pub fn stdout_eq(&self, s: impl AsRef<str>) -> &Self {
        assert_eq!(self.stdout.trim(), s.as_ref().trim());
        self
    }
    /// Receives a line(`\n`)-separated list of patterns and asserts whether stdout contains each pattern.
    #[track_caller]
    pub fn stdout_contains(&self, pats: impl AsRef<str>) -> &Self {
        for pat in line_separated(pats.as_ref()) {
            if !self.stdout.contains(pat) {
                panic!(
                    "assertion failed: `self.stdout.contains(..)`:\n\nEXPECTED:\n{0}\n{2}\n{0}\n\nACTUAL:\n{0}\n{1}\n{0}\n",
                    "-".repeat(60),
                    self.stdout,
                    pat
                );
            }
        }
        self
    }
    /// Receives a line(`\n`)-separated list of patterns and asserts whether stdout contains each pattern.
    #[track_caller]
    pub fn stdout_not_contains(&self, pats: impl AsRef<str>) -> &Self {
        for pat in line_separated(pats.as_ref()) {
            if self.stdout.contains(pat) {
                panic!(
                    "assertion failed: `!self.stdout.contains(..)`:\n\nEXPECTED:\n{0}\n{2}\n{0}\n\nACTUAL:\n{0}\n{1}\n{0}\n",
                    "-".repeat(60),
                    self.stdout,
                    pat
                );
            }
        }
        self
    }

    #[track_caller]
    pub fn stderr_eq(&self, s: impl AsRef<str>) -> &Self {
        assert_eq!(self.stderr.trim(), s.as_ref().trim());
        self
    }
    /// Receives a line(`\n`)-separated list of patterns and asserts whether stderr contains each pattern.
    #[track_caller]
    pub fn stderr_contains(&self, pats: impl AsRef<str>) -> &Self {
        for pat in line_separated(pats.as_ref()) {
            if !self.stderr.contains(pat) {
                panic!(
                    "assertion failed: `self.stderr.contains(..)`:\n\nEXPECTED:\n{0}\n{2}\n{0}\n\nACTUAL:\n{0}\n{1}\n{0}\n",
                    "-".repeat(60),
                    self.stderr,
                    pat
                );
            }
        }
        self
    }
    /// Receives a line(`\n`)-separated list of patterns and asserts whether stderr contains each pattern.
    #[track_caller]
    pub fn stderr_not_contains(&self, pats: impl AsRef<str>) -> &Self {
        for pat in line_separated(pats.as_ref()) {
            if self.stderr.contains(pat) {
                panic!(
                    "assertion failed: `!self.stderr.contains(..)`:\n\nEXPECTED:\n{0}\n{2}\n{0}\n\nACTUAL:\n{0}\n{1}\n{0}\n",
                    "-".repeat(60),
                    self.stderr,
                    pat
                );
            }
        }
        self
    }
}
