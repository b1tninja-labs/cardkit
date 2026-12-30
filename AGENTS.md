# Instructions for coding agents

`cardkit` is a Rust workspace (edition 2024, MSRV 1.85) of small crates for USB and smart-card work. Each crate
is anchored to a primary source and holds no I/O. Read `docs/layout.md` before adding modules and
`docs/design/<crate>.md` before touching a crate: it is the specification the crate was built from.

## Commands

Run these from this directory; all four must pass before a change is done.

    cargo fmt --check
    cargo clippy --all-targets -- -D warnings
    cargo test
    cargo doc --no-deps

`docs/matrix.md` is generated from the ROADMAP tables: after changing a ROADMAP row run `python tools/matrix.py`,
and `python tools/matrix.py --check` exits 1 when the file is stale. Standard library only; do not edit the matrix by hand.

The `pcsc` feature of `apdu-exchange` is built on [pcsckit](https://github.com/b1tninja-labs/pcsckit), a path
dependency on a checkout beside this one (`../pcsckit`), which must be there even with the feature off.
A git worktree under `.claude/worktrees` needs its own `pcsckit` beside it (a junction or link to the checkout). It does the I/O
and holds the `unsafe` code. A change to the feature also needs these (Linux needs `libpcsclite-dev`):

    cargo clippy -p apdu-exchange --features pcsc --all-targets -- -D warnings
    cargo test -p apdu-exchange --features pcsc

While another crate is mid-edit, scope a run with `-p <crate>`.

## Invariants

- `unsafe` is forbidden by the lint table in `Cargo.toml`; do not relax it to make something compile.
- Never run `cargo fmt` or `cargo clippy --fix` outside this directory.
- Do not raise `rust-version` without updating `clippy.toml`, `docs/msrv.md` and CI together.
- Do not add a dependency without saying why in the commit message. The leaf crates take none.
- Write scratch output outside the repository; `git add -A` will commit it.
- A test that cannot fail is not a test: break the code once, watch it fail, revert.
- Cite the standard by section in the doc comment of every type and constant that comes from one.
- A test vector built by hand, not taken from the standard or a real device, is labelled as constructed.
- Tables in the extracted standards are unreliable: read them from the PDF text in raw mode, never from a
  layout extraction alone. Each design document says which tables are ambiguous.
- Commit messages carry no AI attribution trailer.
