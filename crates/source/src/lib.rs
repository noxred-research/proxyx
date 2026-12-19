// SPDX-License-Identifier: AGPL-3.0-only

//! Where the corresponding source of the running ProxyX build is published.
//!
//! The AGPL-3.0 asks a network service to offer its users the source of the version they talk
//! to. Every binary prints this in `--version`, and the control API serves it at
//! `GET /source`. A deployment that runs modified code points `PROXYX_SOURCE_URL` at its own
//! fork; unset, the URL is the project repository.
//!
//! The URL is public by definition, so it is validated: it must be an absolute `http` or
//! `https` URL with a host a remote user can reach, and it must carry no credentials, query or
//! fragment. Errors never repeat the rejected value, which may itself hold a secret.

use std::ffi::OsStr;

use serde::Serialize;
use url::{Host, Url};

/// Environment variable that overrides [`DEFAULT_URL`].
pub const ENV_VAR: &str = "PROXYX_SOURCE_URL";
/// The project repository, from the workspace manifest.
pub const DEFAULT_URL: &str = env!("CARGO_PKG_REPOSITORY");
/// Longest accepted URL, in bytes.
pub const MAX_URL_LEN: usize = 2048;

/// Why a configured source URL was refused.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum SourceUrlError {
    #[error("PROXYX_SOURCE_URL is not valid UTF-8")]
    NotUnicode,
    #[error("the source URL is longer than {MAX_URL_LEN} bytes")]
    TooLong,
    #[error("the source URL contains whitespace or control characters")]
    BadCharacters,
    #[error("the source URL is not an absolute URL")]
    NotAbsolute,
    #[error("the source URL must use http or https")]
    Scheme,
    #[error("the source URL has no host")]
    NoHost,
    #[error(
        "the source URL names this machine (localhost or a loopback address), which remote users cannot reach"
    )]
    NotPublic,
    #[error("the source URL must not contain a user name or password")]
    Credentials,
    #[error("the source URL must not contain a query or a fragment")]
    QueryOrFragment,
}

/// The source offer of this build: the `GET /source` body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Source {
    license: &'static str,
    source_url: String,
    version: &'static str,
    commit: &'static str,
}

impl Source {
    /// The offer for `PROXYX_SOURCE_URL`; the project repository when it is unset or empty.
    pub fn from_env() -> Result<Self, SourceUrlError> {
        Self::from_os(std::env::var_os(ENV_VAR).as_deref())
    }

    /// [`Source::from_env`] with the variable's value passed in.
    pub fn from_os(value: Option<&OsStr>) -> Result<Self, SourceUrlError> {
        match value {
            None => Self::new(None),
            Some(value) => Self::new(Some(value.to_str().ok_or(SourceUrlError::NotUnicode)?)),
        }
    }

    /// The offer for `url`; the project repository when it is `None` or blank.
    pub fn new(url: Option<&str>) -> Result<Self, SourceUrlError> {
        let url = url.map(str::trim).filter(|url| !url.is_empty());
        Ok(Self {
            license: env!("CARGO_PKG_LICENSE"),
            source_url: validate(url.unwrap_or(DEFAULT_URL))?,
            version: env!("CARGO_PKG_VERSION"),
            commit: env!("PROXYX_COMMIT"),
        })
    }

    pub fn url(&self) -> &str {
        &self.source_url
    }

    pub fn version(&self) -> &str {
        self.version
    }

    pub fn commit(&self) -> &str {
        self.commit
    }

    /// The text clap prints after the binary name for `--version`.
    pub fn long_version(&self) -> String {
        format!(
            "{}\ncommit: {}\nlicense: {}\nsource: {}",
            self.version, self.commit, self.license, self.source_url
        )
    }
}

/// Check `raw` and return its normalized form.
pub fn validate(raw: &str) -> Result<String, SourceUrlError> {
    if raw.len() > MAX_URL_LEN {
        return Err(SourceUrlError::TooLong);
    }
    if raw.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(SourceUrlError::BadCharacters);
    }
    let url = Url::parse(raw).map_err(|_| SourceUrlError::NotAbsolute)?;
    if !matches!(url.scheme(), "http" | "https") {
        return Err(SourceUrlError::Scheme);
    }
    let reachable = match url.host() {
        None => return Err(SourceUrlError::NoHost),
        Some(Host::Domain(domain)) => domain != "localhost" && !domain.ends_with(".localhost"),
        Some(Host::Ipv4(ip)) => !(ip.is_loopback() || ip.is_unspecified()),
        Some(Host::Ipv6(ip)) => !(ip.is_loopback() || ip.is_unspecified()),
    };
    if !reachable {
        return Err(SourceUrlError::NotPublic);
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(SourceUrlError::Credentials);
    }
    if url.query().is_some() || url.fragment().is_some() {
        return Err(SourceUrlError::QueryOrFragment);
    }
    Ok(url.into())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn default_is_the_project_repository() {
        for unset in [None, Some(""), Some("  \t")] {
            let source = Source::new(unset).unwrap();
            assert_eq!(source.url(), DEFAULT_URL);
        }
        assert_eq!(DEFAULT_URL, "https://github.com/noxred-research/proxyx");
        assert_eq!(validate(DEFAULT_URL).unwrap(), DEFAULT_URL);
    }

    #[test]
    fn a_fork_url_is_kept_and_normalized() {
        let source = Source::new(Some(" https://git.example.org/team/proxyx-fork ")).unwrap();
        assert_eq!(source.url(), "https://git.example.org/team/proxyx-fork");
        assert_eq!(
            validate("HTTP://Git.Example.ORG").unwrap(),
            "http://git.example.org/"
        );
        assert_eq!(
            validate("https://example.org:8443/a%20b/").unwrap(),
            "https://example.org:8443/a%20b/"
        );
    }

    #[test]
    fn json_carries_url_version_and_commit() {
        let source = Source::new(Some("https://git.example.org/fork")).unwrap();
        let json = serde_json::to_value(&source).unwrap();
        assert_eq!(json["source_url"], "https://git.example.org/fork");
        assert_eq!(json["version"], env!("CARGO_PKG_VERSION"));
        assert_eq!(json["license"], "AGPL-3.0-only");
        assert_eq!(json["commit"], source.commit());
        assert!(!source.commit().is_empty());
        assert_eq!(json.as_object().unwrap().len(), 4);
    }

    #[test]
    fn long_version_lists_the_source() {
        let source = Source::new(Some("https://git.example.org/fork")).unwrap();
        let text = source.long_version();
        let mut lines = text.lines();
        assert_eq!(lines.next(), Some(env!("CARGO_PKG_VERSION")));
        assert_eq!(
            lines.last(),
            Some("source: https://git.example.org/fork"),
            "{text}"
        );
    }

    #[test]
    fn refuses_what_is_not_a_public_web_url() {
        let cases = [
            ("git.example.org/fork", SourceUrlError::NotAbsolute),
            ("/fork", SourceUrlError::NotAbsolute),
            ("ssh://git@example.org/fork", SourceUrlError::Scheme),
            ("file:///srv/proxyx", SourceUrlError::Scheme),
            ("javascript:alert(1)", SourceUrlError::Scheme),
            ("https://", SourceUrlError::NotAbsolute),
            ("https://localhost/fork", SourceUrlError::NotPublic),
            ("https://git.localhost/fork", SourceUrlError::NotPublic),
            ("http://127.0.0.1:3000/fork", SourceUrlError::NotPublic),
            ("http://0.0.0.0/fork", SourceUrlError::NotPublic),
            ("http://[::1]/fork", SourceUrlError::NotPublic),
            ("https://user@example.org/fork", SourceUrlError::Credentials),
            (
                "https://user:hunter2@example.org/fork",
                SourceUrlError::Credentials,
            ),
            (
                "https://:hunter2@example.org/fork",
                SourceUrlError::Credentials,
            ),
            (
                "https://example.org/fork?token=abc",
                SourceUrlError::QueryOrFragment,
            ),
            (
                "https://example.org/fork#readme",
                SourceUrlError::QueryOrFragment,
            ),
            ("https://example.org/a b", SourceUrlError::BadCharacters),
            ("https://example.org/a\nb", SourceUrlError::BadCharacters),
        ];
        for (raw, expected) in cases {
            assert_eq!(validate(raw), Err(expected), "{raw}");
        }
        let long = format!("https://example.org/{}", "a".repeat(MAX_URL_LEN));
        assert_eq!(validate(&long), Err(SourceUrlError::TooLong));
    }

    #[test]
    fn errors_never_repeat_the_rejected_value() {
        let secret = "hunter2";
        let attempts = [
            format!("https://user:{secret}@example.org/fork"),
            format!("https://example.org/fork?token={secret}"),
            format!("ssh://{secret}@example.org/fork"),
            format!("{secret} example.org"),
            secret.to_owned(),
        ];
        for raw in attempts {
            let error = Source::new(Some(&raw)).unwrap_err();
            assert!(!error.to_string().contains(secret), "{error}");
            assert!(!format!("{error:?}").contains(secret), "{error:?}");
        }
    }

    #[test]
    fn environment_value_is_read_and_checked() {
        let from = |value: Option<&str>| Source::from_os(value.map(OsStr::new));
        assert_eq!(from(None).unwrap().url(), DEFAULT_URL);
        assert_eq!(from(Some("")).unwrap().url(), DEFAULT_URL);
        assert_eq!(
            from(Some("https://git.example.org/fork")).unwrap().url(),
            "https://git.example.org/fork"
        );
        assert_eq!(
            from(Some("https://u:p@git.example.org/fork")),
            Err(SourceUrlError::Credentials)
        );
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStrExt as _;
            assert_eq!(
                Source::from_os(Some(OsStr::from_bytes(b"https://git.example.org/\xff"))),
                Err(SourceUrlError::NotUnicode)
            );
        }
    }
}
