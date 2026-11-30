// SPDX-License-Identifier: Apache-2.0 OR MIT

use std::{fs, path::Path, vec::Vec};

#[track_caller]
pub(crate) fn read(path: &Path) -> Vec<u8> {
    match fs::read(path) {
        Ok(bytes) => bytes,
        Err(e) => panic!("failed to read file `{}`: {}", path.display(), e),
    }
}

#[cfg(any(feature = "codegen", feature = "doc"))]
#[track_caller]
pub(crate) fn read_to_string(path: &Path) -> std::string::String {
    match fs::read_to_string(path) {
        Ok(s) => s,
        Err(e) => panic!("failed to read file `{}`: {}", path.display(), e),
    }
}

#[track_caller]
pub(crate) fn write(path: &Path, contents: &[u8]) {
    if let Err(e) = fs::write(path, contents) {
        panic!("failed to write to file `{}`: {}", path.display(), e);
    }
}

#[track_caller]
pub(crate) fn create_dir_all(path: &Path) {
    if let Err(e) = fs::create_dir_all(path) {
        panic!("failed to create directory `{}`: {}", path.display(), e);
    }
}

#[track_caller]
pub(crate) fn copy(from: &Path, to: &Path) {
    if let Err(e) = fs::copy(from, to) {
        panic!("failed to copy file from `{}` to `{}`: {}", from.display(), to.display(), e);
    }
}
