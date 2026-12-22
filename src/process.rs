// SPDX-License-Identifier: Apache-2.0 OR MIT

#[cfg(feature = "cli")]
use std::process::Output;
use std::{
    io::{self, Read as _, Write as _},
    process::{Command, ExitStatus, Stdio},
    string::String,
    thread,
    vec::Vec,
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

/// `run` and `run_with_input` inherit stdout and stderr by default and discard
/// output on explicitly piped streams. `read` and `read_with_input` own stdout
/// for capture, resetting it to inherit afterwards. They leave stderr alone.
/// To capture stdout with [`Command::output`] after a read, set it back to
/// [`Stdio::piped`].
/// `read` sets stdin to null so the child sees EOF even in interactive tests.
///
/// The `*_with_input` methods replace stdin and reset it to null after use.
/// Input is intended for the direct child. Once it exits, any unread input
/// may be discarded even if a descendant has inherited stdin. Use the pipe
/// only for reading. Reopening it for writing can prevent EOF.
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
        read(self.stdin(Stdio::null()), None)
    }
    #[track_caller]
    fn read_with_input(&mut self, input: impl AsRef<[u8]>) -> String {
        read(self, Some(input.as_ref()))
    }
}

// Start the writer before spawning the child. Even a small write can block
// if the child fills stdout or stderr before reading stdin.
fn with_input<T>(
    cmd: &mut Command,
    input: &[u8],
    run: impl FnOnce(&mut Command) -> io::Result<T>,
) -> io::Result<T> {
    thread::scope(|scope| {
        let (reader, mut writer) = io::pipe()?;
        let stdin = reader.try_clone()?;
        let handle = if input.is_empty() {
            drop(writer);
            None
        } else {
            Some(thread::Builder::new().spawn_scoped(scope, move || writer.write_all(input))?)
        };
        let result = run(cmd.stdin(stdin));
        // Command retains its read end even on spawn failure.
        cmd.stdin(Stdio::null());
        if let Some(handle) = handle {
            // The child may exit early and leave stdin open in a grandchild.
            // Drain leftover input before joining the writer. The child may
            // also have set O_NONBLOCK on our shared read end.
            // Never read more than we sent, even if another process opens
            // the pipe for writing.
            let mut reader = reader.take(input.len() as u64);
            while !handle.is_finished() {
                match io::copy(&mut reader, &mut io::sink()) {
                    Ok(_) => break,
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => thread::yield_now(),
                    Err(e) => return Err(e),
                }
            }
            drop(reader);
            handle.join().unwrap()?;
        }
        result
    })
}

#[track_caller]
fn execute<T>(
    cmd: &mut Command,
    input: Option<&[u8]>,
    run: impl FnOnce(&mut Command) -> io::Result<T>,
) -> T {
    let res = match input {
        None => run(cmd),
        Some(input) => with_input(cmd, input, run),
    };
    // The Debug implementation of Command may include environment variables.
    match res {
        Ok(output) => output,
        Err(e) => panic!("failed to execute {:?}: {}", cmd.get_program(), e),
    }
}

// Drain piped streams concurrently without buffering discarded output.
fn wait(cmd: &mut Command, mut stdout: impl io::Write) -> io::Result<ExitStatus> {
    let mut child = cmd.spawn()?;
    drop(child.stdin.take());
    let drained = match (child.stdout.take(), child.stderr.take()) {
        (Some(mut out), Some(mut err)) => {
            let drain = thread::Builder::new().spawn(move || io::copy(&mut err, &mut io::sink()));
            let handle = match drain {
                Ok(handle) => handle,
                Err(e) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(e);
                }
            };
            let result = io::copy(&mut out, &mut stdout);
            result.and(handle.join().unwrap())
        }
        (Some(mut out), None) => io::copy(&mut out, &mut stdout),
        (None, Some(mut err)) => io::copy(&mut err, &mut io::sink()),
        (None, None) => Ok(0),
    };
    let status = child.wait();
    drained?;
    status
}

#[track_caller]
pub(crate) fn status(cmd: &mut Command, input: Option<&[u8]>) -> ExitStatus {
    execute(cmd, input, |cmd| wait(cmd, io::sink()))
}

#[cfg(feature = "cli")]
#[track_caller]
pub(crate) fn output(cmd: &mut Command, input: Option<&[u8]>) -> Output {
    execute(cmd, input, |cmd| {
        let result = cmd.stdout(Stdio::piped()).output();
        cmd.stdout(Stdio::inherit());
        result
    })
}

#[track_caller]
fn read(cmd: &mut Command, input: Option<&[u8]>) -> String {
    let mut bytes = Vec::new();
    // Do not capture and replay stderr. A descendant may keep it open and
    // another thread may be holding the parent's stderr lock.
    let status = execute(cmd, input, |cmd| {
        let result = wait(cmd.stdout(Stdio::piped()), &mut bytes);
        cmd.stdout(Stdio::inherit());
        result
    });
    assert_status(status, cmd);
    let mut output = match String::from_utf8(bytes) {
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

#[cfg(test)]
#[cfg(unix)]
mod tests {
    use std::{sync::mpsc, thread, time::Duration, vec};

    use super::*;

    #[test]
    #[cfg_attr(miri, ignore)] // Miri doesn't support std::process::Command: https://github.com/rust-lang/miri/issues/3374
    fn large_input() {
        for size in [128 * 1024, 1024 * 1024] {
            let (tx, rx) = mpsc::channel();
            let h = thread::spawn(move || {
                let input = vec![b'x'; size];
                // Fill stdout before reading any input.
                let mut cmd =
                    cmd!("sh", "-c", "dd if=/dev/zero bs=1024 count=256 2>/dev/null && cat");
                let output = cmd.read_with_input(&input);
                assert!(output.as_bytes()[256 * 1024..] == input);
                // Reusing a command with piped output must also drain it.
                cmd.stdout(Stdio::piped()).run();
                cmd.run_with_input(&input);
                cmd!("sh", "-c", "cat >&2").stderr(Stdio::piped()).run_with_input(&input);
                cmd!("sh", "-c", "cat >&2; printf ok")
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped())
                    .run_with_input(&input);
                tx.send(()).unwrap();
            });
            rx.recv_timeout(Duration::from_secs(30)).unwrap();
            h.join().unwrap();
        }
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn redirection() {
        let (mut stderr, writer) = io::pipe().unwrap();
        let mut cmd = cmd!("sh", "-c", "printf data; printf log >&2");
        cmd.stdout(Stdio::null()).stderr(writer);
        assert_eq!(cmd.read(), "data");
        assert_eq!(cmd.read_with_input(""), "data");
        drop(cmd);
        let mut log = String::new();
        stderr.read_to_string(&mut log).unwrap();
        assert_eq!(log, "loglog");
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[cfg_attr(miri, ignore)]
    fn stdin_is_a_pipe() {
        let mut cmd = cmd!("sh", "-c", "test -p /dev/stdin && cat");
        assert_eq!(cmd.read_with_input("data"), "data");
        assert_eq!(cmd.read_with_input(""), "");
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn read_while_stderr_is_locked() {
        let (tx, rx) = mpsc::channel();
        let stderr = io::stderr();
        let lock = stderr.lock();
        let h = thread::spawn(move || {
            tx.send(cmd!("printf", "ok").read()).unwrap();
        });
        let result = rx.recv_timeout(Duration::from_secs(30));
        drop(lock);
        h.join().unwrap();
        assert_eq!(result.unwrap(), "ok");
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn spawn_failure() {
        let mut cmd = Command::new("/dev/null/missing");
        let input = vec![0; 1024 * 1024];
        assert!(with_input(&mut cmd, &input, Command::output).is_err());
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn command_failure() {
        let err = std::panic::catch_unwind(|| {
            Command::new("false").env("TEST_VALUE", "private-value").run();
        })
        .unwrap_err();
        let msg = err.downcast_ref::<String>().unwrap();
        assert!(!msg.contains("private-value"));
    }
}
