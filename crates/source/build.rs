// SPDX-License-Identifier: AGPL-3.0-only

//! Records the commit the binary is built from as `PROXYX_COMMIT`.
//!
//! Order: the `PROXYX_BUILD_COMMIT` environment variable (container and packaging builds have
//! no `.git`), then `git rev-parse HEAD` in the source tree, then `unknown`.

use std::path::Path;
use std::process::Command;

fn git(dir: &Path, args: &[&str]) -> Option<String> {
    let output = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8(output.stdout).ok()?;
    let text = text.trim();
    (!text.is_empty()).then(|| text.to_owned())
}

/// Re-run when the checked-out commit changes: `HEAD`, the branch it names, and the packed refs.
fn watch_git(dir: &Path) {
    let mut paths = vec![git(dir, &["rev-parse", "--git-path", "HEAD"])];
    paths.push(git(dir, &["rev-parse", "--git-path", "packed-refs"]));
    if let Some(reference) = git(dir, &["symbolic-ref", "-q", "HEAD"]) {
        paths.push(git(dir, &["rev-parse", "--git-path", &reference]));
    }
    for path in paths.into_iter().flatten() {
        let path = Path::new(&path);
        let path = if path.is_absolute() {
            path.to_path_buf()
        } else {
            dir.join(path)
        };
        println!("cargo:rerun-if-changed={}", path.display());
    }
}

fn main() {
    println!("cargo:rerun-if-env-changed=PROXYX_BUILD_COMMIT");
    println!("cargo:rerun-if-changed=build.rs");
    let dir = std::path::PathBuf::from(
        std::env::var_os("CARGO_MANIFEST_DIR").expect("cargo sets CARGO_MANIFEST_DIR"),
    );
    let dir = dir.as_path();
    let commit = match std::env::var("PROXYX_BUILD_COMMIT") {
        Ok(value) if !value.trim().is_empty() => value.trim().to_owned(),
        _ => {
            watch_git(dir);
            git(dir, &["rev-parse", "HEAD"]).unwrap_or_else(|| "unknown".to_owned())
        }
    };
    let valid = !commit.is_empty()
        && commit.len() <= 64
        && commit
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
    assert!(
        valid,
        "PROXYX_BUILD_COMMIT must be 1 to 64 characters of [0-9A-Za-z._-]"
    );
    println!("cargo:rustc-env=PROXYX_COMMIT={commit}");
}
