// SPDX-License-Identifier: AGPL-3.0-only

//! `proxyx-intercept --version` names where the source of the build is offered.
#![allow(clippy::unwrap_used)]

use std::process::{Command, Output};

const BIN: &str = env!("CARGO_BIN_EXE_proxyx-intercept");

fn run(source_url: Option<&str>, args: &[&str]) -> Output {
    let mut command = Command::new(BIN);
    command.args(args).env_remove("PROXYX_SOURCE_URL");
    if let Some(url) = source_url {
        command.env("PROXYX_SOURCE_URL", url);
    }
    command.output().unwrap()
}

#[test]
fn version_prints_the_project_repository_by_default() {
    let out = run(None, &["--version"]);
    assert!(out.status.success(), "{out:?}");
    let text = String::from_utf8(out.stdout).unwrap();
    let mut lines = text.lines();
    assert_eq!(
        lines.next(),
        Some(concat!("proxyx-intercept ", env!("CARGO_PKG_VERSION")))
    );
    let rest: Vec<_> = lines.collect();
    assert_eq!(rest.len(), 3, "{text}");
    assert!(rest[0].starts_with("commit: ") && rest[0].len() > "commit: ".len());
    assert_eq!(rest[1], "license: AGPL-3.0-only");
    assert_eq!(rest[2], "source: https://github.com/noxred-research/proxyx");
}

#[test]
fn version_prints_the_configured_fork() {
    let out = run(
        Some("https://git.example.org/team/proxyx-fork"),
        &["--version"],
    );
    assert!(out.status.success(), "{out:?}");
    let text = String::from_utf8(out.stdout).unwrap();
    assert!(
        text.lines()
            .any(|l| l == "source: https://git.example.org/team/proxyx-fork"),
        "{text}"
    );
}

#[test]
fn an_invalid_source_url_is_refused_without_echoing_it() {
    for bad in [
        "https://user:hunter2@git.example.org/fork",
        "https://git.example.org/fork?token=hunter2",
        "ftp://hunter2.example.org/fork",
    ] {
        let out = run(Some(bad), &["--version"]);
        assert!(!out.status.success(), "{bad}");
        assert!(out.stdout.is_empty(), "{bad}");
        let err = String::from_utf8(out.stderr).unwrap();
        assert!(err.contains("PROXYX_SOURCE_URL"), "{err}");
        assert!(!err.contains("hunter2"), "{err}");
    }
}
