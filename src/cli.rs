// SPDX-License-Identifier: Apache-2.0 OR MIT

#![allow(clippy::must_use_candidate)]

use std::{
    process::{Command, ExitStatus, Output},
    string::String,
};

use crate::process::output;

/// Captures stdout and, unless explicitly redirected, stderr.
/// As with [`crate::process::CommandExt::read`], stdout is reset to inherit
/// after each assertion.
/// The `*_with_input` methods use the same stdin as [`crate::process::CommandExt`].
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

#[cfg(test)]
#[cfg(unix)]
mod tests {
    use std::{sync::mpsc, thread, time::Duration, vec};

    use super::*;
    use crate::process::{CommandExt as _, cmd};

    #[test]
    #[cfg_attr(miri, ignore)]
    fn capture_after_read() {
        let mut cmd = cmd!("sh", "-c", r#"printf %s "$@" >&2"#, "sh");
        assert_eq!(cmd.read(), "");
        cmd.arg("message").assert_success().stderr_eq("message");
        cmd.assert_success_with_input("").stderr_eq("message");
        cmd.stderr(std::process::Stdio::null());
        cmd.assert_success().stderr_eq("");
        cmd.assert_success_with_input("").stderr_eq("");
    }

    #[test]
    #[cfg_attr(miri, ignore)] // Miri doesn't support std::process::Command: https://github.com/rust-lang/miri/issues/3374
    fn large_input() {
        for size in [128 * 1024, 1024 * 1024] {
            let (tx, rx) = mpsc::channel();
            let h = thread::spawn(move || {
                let input = vec![b'x'; size];
                let output = Command::new("cat").assert_success_with_input(&input);
                assert!(output.stdout.as_bytes() == input);
                Command::new("true").assert_success_with_input(&input);
                Command::new("false").assert_failure_with_input(&input);
                tx.send(()).unwrap();
            });
            rx.recv_timeout(Duration::from_secs(30)).unwrap();
            h.join().unwrap();
        }
    }
}
