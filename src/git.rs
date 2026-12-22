// SPDX-License-Identifier: Apache-2.0 OR MIT

use std::{
    borrow::ToOwned as _,
    env,
    path::{Path, PathBuf},
    str,
    string::String,
    vec::Vec,
};

use crate::{
    fs,
    process::{self, CommandExt as _, cmd},
};

#[track_caller]
pub fn assert_diff(expected_path: impl AsRef<Path>, actual: impl AsRef<[u8]>) {
    let actual = actual.as_ref();
    let expected_path = expected_path.as_ref();
    if !expected_path.is_file() {
        fs::create_dir_all(expected_path.parent().unwrap());
        fs::write(expected_path, b"");
    }
    let expected = fs::read(expected_path);
    if expected != actual {
        if env::var_os("CI").is_some() {
            let color = if env::var_os("GITHUB_ACTIONS").is_some() {
                &["-c", "color.ui=always"][..]
            } else {
                &[]
            };
            let mut git = cmd!("git", "-c", "core.fsmonitor=false", "--no-pager");
            git.args(color).args(&["diff", "--no-index", "--"][..]).arg(expected_path).arg("-");
            // Git may normalize line endings even with --no-index.
            let status = process::status(&mut git, Some(actual));
            match status.code() {
                Some(0) => panic!(
                    "assertion failed: bytes differ in {} but git diff found no changes; \
                     check line endings and Git attributes",
                    expected_path.display(),
                ),
                Some(1) => panic!(
                    "assertion failed; please run test locally and commit resulting changes to {}",
                    expected_path.display(),
                ),
                _ => panic!("git diff failed ({})", status),
            }
        }
        fs::write(expected_path, actual);
    }
}

#[track_caller]
pub fn ls_files(dir: impl AsRef<Path>, filters: &[&str]) -> Vec<(String, PathBuf)> {
    let dir = dir.as_ref();
    cmd!("git", "-c", "core.fsmonitor=false", "--no-pager", "ls-files")
        .args(filters)
        .current_dir(dir)
        .read()
        .lines()
        .map(str::trim)
        .filter_map(|f| {
            if f.is_empty() {
                return None;
            }
            let p = dir.join(f);
            if !p.exists() {
                return None;
            }
            Some((f.to_owned(), p))
        })
        .collect()
}

#[track_caller]
pub fn copy_tracked_files(from: impl AsRef<Path>, to: impl AsRef<Path>) {
    let from = from.as_ref();
    let to = to.as_ref();
    for (file_name, from) in ls_files(from, &[]) {
        let to = &to.join(file_name);
        if !to.parent().unwrap().is_dir() {
            fs::create_dir_all(to.parent().unwrap());
        }
        fs::copy(&from, to);
    }
}
