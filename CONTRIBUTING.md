# Contributing to cardkit

1. Install Rust with `rustup`; `rust-toolchain.toml` selects the stable channel and the components. Python 3 is
   needed only for `tools/matrix.py`.
2. Read `docs/layout.md` and `docs/design/<crate>.md` for the crate you are changing. The design document is
   the specification the crate was built from.
3. Make a change with a test that fails without it. Break the code once, watch the test fail, and revert.
4. Run the gates from the repository root; CI runs the same ones:

       cargo fmt --check
       cargo clippy --all-targets -- -D warnings
       cargo test
       cargo doc --no-deps
       python tools/matrix.py --check

   If you changed a `ROADMAP.md` row, run `python tools/matrix.py` first: `docs/matrix.md` is generated and is
   not edited by hand.
5. Keep commits small, with a message that says why. Open a pull request against `main`.

## Rules that are easy to miss

- Every type and constant that comes from a standard cites it by section in its doc comment, and a test
  vector made by hand rather than taken from the standard or a device is labelled as constructed. Do not state
  a section number or normative wording from memory: read the standard.
- No `unsafe` (the workspace lint table forbids it) and no I/O. A dependency needs a reason in the commit
  message; the leaf crates take none.
- The crates are `#![no_std]`. Do not add a `std` or `alloc` dependency to library code.

Compatibility: the crates build on Rust 1.85 and newer. A change that needs a newer compiler is a breaking
decision recorded in `docs/msrv.md`, not a drive-by.
