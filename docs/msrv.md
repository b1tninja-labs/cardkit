# MSRV policy

The minimum supported Rust version is **1.85**, declared as `rust-version` in the manifest and mirrored
in `clippy.toml` (`msrv`). It is the first release that supports edition 2024.

- CI runs the tests on stable and a job on 1.85 so the claim is tested, not asserted. The 1.85 job runs
  `cargo test` only; it does not run clippy (see below).
- CI also builds every crate's library for `thumbv7em-none-eabi` and `thumbv6m-none-eabi`, so the `no_std` claim is
  tested too. Build only: nothing is run on those targets.
- Raising the MSRV is a minor-version change at best, announced in the changelog, and never silent.
- `rust-toolchain.toml` pins the channel `stable` for development only; it does not set the MSRV.

## What has been measured

Measured by hand on 2026-11-13 on Windows (`x86_64-pc-windows-msvc` unless stated), with the toolchains named. The CI
workflow in `.github/workflows/ci.yml` had not run when this was written, so none of these are CI results.

| Claim | Command | Result |
|---|---|---|
| Tests pass on Rust 1.85.0 | `cargo +1.85.0 test` (after `cargo clean -p ccid-proto`) | passes |
| Clippy on Rust 1.85.0 | `cargo +1.85.0 clippy --all-targets -- -D warnings` | see the note below |
| Tests pass on 32-bit Windows | `cargo test --target i686-pc-windows-msvc` | passes, with the one rename below |
| All six libraries build for bare metal | `cargo build --workspace --lib --target thumbv7em-none-eabi`, and the same for `thumbv6m-none-eabi` | builds; nothing was run on a target |

Notes:

- A first run on 1.85.0 failed to compile `ccid-proto`'s tests once. It was not reproduced in the run recorded
  above, which came after `cargo clean -p ccid-proto`, so its cause is unknown. A later fresh-target run on 1.85.0
  found that clippy with `-D warnings` fails to compile `ccid-proto` (lib and lib test) on two
  `clippy::precedence` findings, at `crates/ccid-proto/src/interrupt.rs` lines 51 and 85; clippy 0.1.85 without
  `-D warnings` reports them as warnings, and the stable clippy (0.1.99) reports neither. Whether that is what the first
  failure was is a guess. Until those two expressions are parenthesised, the clippy gate is a stable-toolchain
  gate, not an MSRV one.
- On Windows the `ccid-usb` integration test `tests/setup.rs` cannot run as built: its binary name contains
  "setup", and Windows then asks for elevation instead of running it. Renaming the target (the file renamed
  to `tests/open_reader.rs` ran and passed 15 tests; renamed to `tests/reader_setup.rs` it still failed) lets the
  rest of the suite run. This is the behaviour as observed; no Microsoft documentation was consulted for the
  cause. The file is not renamed in the repository.
- The `i686-pc-windows-msvc` run is a second word-size and target check, not a test on a real 32-bit machine.
