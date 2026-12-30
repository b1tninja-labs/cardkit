# MSRV policy

The minimum supported Rust version is **1.85**, declared as `rust-version` in the manifest and mirrored
in `clippy.toml` (`msrv`). It is the first release that supports edition 2024.

- CI runs the tests on stable and a job on 1.85 so the claim is tested, not asserted. The 1.85 job runs
  `cargo test` and clippy.
- CI also builds every crate's library for `thumbv7em-none-eabi` and `thumbv6m-none-eabi`, so the `no_std` claim is
  tested too. Build only: nothing is run on those targets.
- Raising the MSRV is a minor-version change at best, announced in the changelog, and never silent.
- `rust-toolchain.toml` pins the channel `stable` for development only; it does not set the MSRV.

## What has been measured

Measured by hand on 2026-11-13 on Windows (`x86_64-pc-windows-msvc` unless stated), with the toolchains named. The CI
workflow in `.github/workflows/ci.yml` had not run when this table was written, so none of these are CI results.

It has run since: GitHub Actions run 43543617695 on `main`, 2026-11-14 (`ubuntu-latest`), where `check`, `msrv`,
`no_std (thumbv7em-none-eabi)` and `no_std (thumbv6m-none-eabi)` all concluded success. That is a Linux runner passing
the jobs: it confirms the 1.85 `cargo test` and clippy and the two bare-metal library builds. It does not cover the
32-bit Windows run or the `tests/setup.rs` note, and it does not show that a deliberate break fails a job.

| Claim | Command | Result |
|---|---|---|
| Tests pass on Rust 1.85.0 | `cargo +1.85.0 test` (after `cargo clean -p ccid-proto`) | passes |
| Clippy on Rust 1.85.0 | `cargo +1.85.0 clippy --all-targets -- -D warnings` | passes after two parenthesisations in `ccid-proto` (see the note) |
| Tests pass on 32-bit Windows | `cargo test --target i686-pc-windows-msvc` | passes, with the one rename below |
| All six libraries build for bare metal | `cargo build --workspace --lib --target thumbv7em-none-eabi`, and the same for `thumbv6m-none-eabi` | builds; nothing was run on a target |

Notes:

- `ccid-proto` has since become the module `ccid_usb::proto`; the rows and notes here name it as it was run.

- Clippy 0.1.85 with `-D warnings` failed to compile `ccid-proto` (lib and lib test) on two `clippy::precedence`
  findings, `b >> (bit % 8) & 1` and `u8::from(present) | u8::from(changed) << 1` in `src/interrupt.rs`; the stable
  clippy (0.1.99) reported neither. Both expressions are now parenthesised, with the same meaning, and clippy passes on
  1.85.0 and on stable. The earlier note that `cargo +1.85.0 test` failed once to compile `ccid-proto`'s tests was this
  clippy run: the failing command in that chained invocation was `cargo +1.85.0 clippy`, and its error names
  `ccid-proto (lib test)`. `cargo +1.85.0 test` itself never failed.
- On Windows the `ccid-usb` integration test `tests/setup.rs` cannot run as built: its binary name contains
  "setup", and Windows then asks for elevation instead of running it. Renaming the target (the file renamed
  to `tests/open_reader.rs` ran and passed 15 tests; renamed to `tests/reader_setup.rs` it still failed) lets the
  rest of the suite run. This is the behaviour as observed; no Microsoft documentation was consulted for the
  cause. The file is not renamed in the repository.
- The `i686-pc-windows-msvc` run is a second word-size and target check, not a test on a real 32-bit machine.
