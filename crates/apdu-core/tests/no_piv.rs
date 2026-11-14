//! `apdu-core` must not know PIV (docs/design/layers.md §2): no dependency on a PIV crate and no use of one in its
//! source. Names in comments that say a type "carries no PIV meaning" are not uses.

use std::fs;
use std::path::Path;

fn crate_dir() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
}

#[test]
fn the_manifest_names_no_piv_dependency() {
    let manifest = fs::read_to_string(crate_dir().join("Cargo.toml")).expect("Cargo.toml");
    let deps: Vec<&str> = manifest
        .lines()
        .skip_while(|l| !l.trim_start().starts_with("[dependencies]"))
        .skip(1)
        .take_while(|l| !l.trim_start().starts_with('['))
        .filter(|l| !l.trim_start().starts_with('#'))
        .collect();
    assert!(
        deps.iter().all(|l| !l.to_lowercase().contains("piv")),
        "a PIV dependency in apdu-core: {deps:?}"
    );
}

#[test]
fn no_source_file_uses_a_piv_crate() {
    for entry in fs::read_dir(crate_dir().join("src")).expect("src") {
        let path = entry.expect("entry").path();
        if path.extension().is_some_and(|e| e == "rs") {
            let text = fs::read_to_string(&path).expect("source");
            for (n, line) in text.lines().enumerate() {
                let code = line.split("//").next().unwrap_or("");
                assert!(
                    !code.contains("piv_model") && !code.contains("piv-model"),
                    "{}:{} uses a PIV crate: {line}",
                    path.display(),
                    n + 1
                );
            }
        }
    }
}
