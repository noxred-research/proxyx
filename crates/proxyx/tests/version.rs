// SPDX-License-Identifier: AGPL-3.0-only

//! `proxyx --version` names where the source of the build is offered.
#![allow(clippy::unwrap_used)]

use std::process::{Command, Output};

const BIN: &str = env!("CARGO_BIN_EXE_proxyx");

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
        Some(concat!("proxyx ", env!("CARGO_PKG_VERSION")))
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

#[tokio::test]
async fn control_api_offers_the_configured_source_without_credentials() -> anyhow::Result<()> {
    use std::time::Duration;

    let Ok(redis) = std::env::var("PROXYX_TEST_REDIS_URL") else {
        eprintln!("SKIP: PROXYX_TEST_REDIS_URL is not set");
        return Ok(());
    };
    let dir = tempfile::tempdir()?;
    let addr = std::net::TcpListener::bind("127.0.0.1:0")?.local_addr()?;
    let url = "https://git.example.org/team/proxyx-fork";
    let client = reqwest::Client::builder().no_proxy().build()?;
    let mut api = tokio::process::Command::new(BIN)
        .args(["control", "api"])
        .current_dir(dir.path())
        .env_clear()
        .env("PROXYX_SOURCE_URL", url)
        .env("PROXYX_CONTROL_DATABASE_URL", "sqlite://api.db?mode=rwc")
        .env("PROXYX_CONTROL_REDIS_URL", redis)
        .env("PROXYX_CONTROL_API_ADDR", addr.to_string())
        .env("PROXYX_CONTROL_CLICKHOUSE__URL", "http://127.0.0.1:1")
        .env("AWS_EC2_METADATA_DISABLED", "true")
        .kill_on_drop(true)
        .spawn()?;
    let body = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            if let Some(status) = api.try_wait()? {
                anyhow::bail!("control API exited during startup: {status}");
            }
            match client.get(format!("http://{addr}/source")).send().await {
                Err(e) if e.is_connect() => tokio::time::sleep(Duration::from_millis(50)).await,
                response => {
                    let response = response?.error_for_status()?;
                    return Ok::<_, anyhow::Error>(response.json::<serde_json::Value>().await?);
                }
            }
        }
    })
    .await??;
    api.kill().await?;
    assert_eq!(body["source_url"], url);
    assert_eq!(body["license"], "AGPL-3.0-only");
    assert_eq!(body["version"], env!("CARGO_PKG_VERSION"));
    assert!(body["commit"].as_str().is_some_and(|s| !s.is_empty()));
    assert_eq!(body.as_object().unwrap().len(), 4);
    Ok(())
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
