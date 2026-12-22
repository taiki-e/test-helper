# Changelog

All notable changes to this project will be documented in this file.

This project adheres to [Semantic Versioning](https://semver.org).

Releases may yanked if there is a security bug, a soundness bug, or a regression.

<!--
Note: In this file, do not use the hard wrap in the middle of a sentence for compatibility with GitHub comment style markdown rendering.
-->

## [Unreleased]

## [0.3.0] - 2026-12-22

- Add `process::{cmd,CommandExt}` under `process` feature.

- Rename `cli::CommandExt` to `CommandTestExt`.

- Replace `cli::CommandExt::spawn_with_stdin` and `cli::ChildExt` with `cli::CommandTestExt::{assert_success_with_input,assert_failure_with_input}`.

## [0.2.1] - 2026-12-02

- Fix `clippy::useless_attribute` warning in generated code of `codegen::gen_track_size`.

## [0.2.0] - 2026-11-30

- Make `std` feature default.

- Make `NotSync` `RefUnwindSafe`.

- Make `NotRefUnwindSafe` `Sync`.

- Remove dependency on `fs-err`.

- Remove dependency on `globset`.

- Reduce generated code size of `codegen::{gen_assert_impl, gen_track_size}`.

## [0.1.0] - 2026-11-26

Initial release

[Unreleased]: https://github.com/taiki-e/test-helper/compare/v0.3.0...HEAD
[0.3.0]: https://github.com/taiki-e/test-helper/compare/v0.2.1...v0.3.0
[0.2.1]: https://github.com/taiki-e/test-helper/compare/v0.2.0...v0.2.1
[0.2.0]: https://github.com/taiki-e/test-helper/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/taiki-e/test-helper/releases/tag/v0.1.0
