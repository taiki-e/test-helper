// SPDX-License-Identifier: Apache-2.0 OR MIT

#[cfg(feature = "cli")]
use std::process::Output;
use std::{
    io::{self, Write as _},
    process::{Child, Command, ExitStatus, Stdio},
    string::String,
};

#[macro_export]
macro_rules! cmd {
    ($program:expr $(, $arg:expr)* $(,)?) => {{
        let mut _cmd = $crate::__private::Command::new($program);
        $(_cmd.arg($arg);)*
        _cmd
    }};
}
pub use cmd;

pub trait CommandExt {
    fn run(&mut self);
    fn run_with_input(&mut self, input: impl AsRef<[u8]>);
    fn read(&mut self) -> String;
    fn read_with_input(&mut self, input: impl AsRef<[u8]>) -> String;
}
impl CommandExt for Command {
    #[track_caller]
    fn run(&mut self) {
        assert_status(status(self, None), self);
    }
    #[track_caller]
    fn run_with_input(&mut self, input: impl AsRef<[u8]>) {
        assert_status(status(self, Some(input.as_ref())), self);
    }
    #[track_caller]
    fn read(&mut self) -> String {
        read(self, None)
    }
    #[track_caller]
    fn read_with_input(&mut self, input: impl AsRef<[u8]>) -> String {
        read(self, Some(input.as_ref()))
    }
}

fn with_input<T>(
    cmd: &mut Command,
    input: &[u8],
    wait: impl FnOnce(Child) -> io::Result<T>,
) -> io::Result<T> {
    let mut child = cmd.stdin(Stdio::piped()).spawn()?;
    let res = child.stdin.take().unwrap().write_all(input);
    let output = wait(child)?;
    res?;
    Ok(output)
}

#[track_caller]
fn execute<T>(
    cmd: &mut Command,
    input: Option<&[u8]>,
    run: impl FnOnce(&mut Command) -> io::Result<T>,
    wait: impl FnOnce(Child) -> io::Result<T>,
) -> T {
    let res = match input {
        None => run(cmd),
        Some(input) => with_input(cmd, input, wait),
    };
    // The Debug implementation of Command may include environment variables.
    match res {
        Ok(output) => output,
        Err(e) => panic!("failed to execute {:?}: {}", cmd.get_program(), e),
    }
}

#[track_caller]
pub(crate) fn status(cmd: &mut Command, input: Option<&[u8]>) -> ExitStatus {
    execute(cmd, input, Command::status, |mut child| child.wait())
}

#[cfg(feature = "cli")]
#[track_caller]
pub(crate) fn output(cmd: &mut Command, input: Option<&[u8]>) -> Output {
    execute(
        cmd.stdout(Stdio::piped()).stderr(Stdio::piped()),
        input,
        Command::output,
        Child::wait_with_output,
    )
}

#[track_caller]
fn read(cmd: &mut Command, input: Option<&[u8]>) -> String {
    let output = execute(
        cmd.stdout(Stdio::piped()).stderr(Stdio::inherit()),
        input,
        Command::output,
        Child::wait_with_output,
    );
    assert_status(output.status, cmd);
    let mut output = match String::from_utf8(output.stdout) {
        Ok(output) => output,
        Err(e) => panic!("failed to parse stdout from {:?}: {}", cmd.get_program(), e.utf8_error()),
    };
    while output.ends_with('\n') || output.ends_with('\r') {
        output.pop();
    }
    output
}

#[track_caller]
fn assert_status(status: ExitStatus, cmd: &Command) {
    assert!(status.success(), "{:?} didn't exit successfully ({})", cmd.get_program(), status);
}
