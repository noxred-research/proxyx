use std::borrow::Cow;

use sentry::ClientInitGuard;
use sentry::protocol::{Context, Event, Value};
use serde::{Deserialize, Serialize};

use crate::redact;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct SentryConfig {
    pub dsn: Option<String>,
    pub environment: Option<String>,
    pub release: Option<String>,
    pub sample_rate: f32,
    pub traces_sample_rate: f32,
}

impl Default for SentryConfig {
    fn default() -> Self {
        Self {
            dsn: None,
            environment: None,
            release: None,
            sample_rate: 1.0,
            traces_sample_rate: 0.0,
        }
    }
}

/// The SDK refuses a rate outside 0.0 to 1.0 by panicking; keep a bad
/// configuration value from aborting the process.
fn unit_rate(rate: f32, fallback: f32) -> f32 {
    if rate.is_nan() {
        fallback
    } else {
        rate.clamp(0.0, 1.0)
    }
}

fn redact_text(text: &mut String) {
    if let Cow::Owned(redacted) = redact::text(text) {
        *text = redacted;
    }
}

fn redact_value(value: &mut Value) {
    match value {
        Value::String(text) => redact_text(text),
        Value::Array(items) => items.iter_mut().for_each(redact_value),
        Value::Object(fields) => fields.values_mut().for_each(redact_value),
        _ => {}
    }
}

/// Hide URL credentials in everything a log record put on a Sentry event:
/// the message, log-entry parameters, exception texts, breadcrumbs, tags,
/// extra fields and the custom contexts, where `tracing` fields (such as
/// `error = ?err`) land.
fn scrub(mut event: Event<'static>) -> Option<Event<'static>> {
    if let Some(message) = &mut event.message {
        redact_text(message);
    }
    if let Some(entry) = &mut event.logentry {
        redact_text(&mut entry.message);
        entry.params.iter_mut().for_each(redact_value);
    }
    for exception in &mut event.exception.values {
        if let Some(value) = &mut exception.value {
            redact_text(value);
        }
    }
    for crumb in &mut event.breadcrumbs.values {
        if let Some(message) = &mut crumb.message {
            redact_text(message);
        }
        crumb.data.values_mut().for_each(redact_value);
    }
    event.tags.values_mut().for_each(redact_text);
    for context in event.contexts.values_mut() {
        if let Context::Other(fields) = context {
            fields.values_mut().for_each(redact_value);
        }
    }
    event.extra.values_mut().for_each(redact_value);
    Some(event)
}

/// Initialize Sentry. Returns guard that must be held until shutdown.
/// If DSN is None, returns None (no-op for local dev).
pub fn init(config: &SentryConfig, service_name: &str) -> Option<ClientInitGuard> {
    let dsn = config.dsn.as_ref()?;

    let environment = config
        .environment
        .clone()
        .unwrap_or_else(|| "development".into());

    let release = config
        .release
        .clone()
        .or_else(|| option_env!("CARGO_PKG_VERSION").map(String::from));

    let mut options = sentry::ClientOptions::new()
        .environment(environment)
        .maybe_release(release)
        .sample_rate(unit_rate(config.sample_rate, 1.0))
        .attach_stacktrace(true)
        .send_default_pii(false)
        .before_send(scrub);
    // Left unset, traces stay disabled; an explicit 0.0 would still build
    // unsampled transactions for every span.
    let traces_rate = unit_rate(config.traces_sample_rate, 0.0);
    if traces_rate > 0.0 {
        options = options.traces_sample_rate(traces_rate);
    }
    let guard = sentry::init((dsn.as_str(), options));

    sentry::configure_scope(|scope| {
        scope.set_tag("service", service_name);
    });

    Some(guard)
}

#[cfg(test)]
mod tests {
    use sentry::protocol::{Breadcrumb, Exception, LogEntry};

    use super::*;

    #[test]
    fn sentry_events_lose_url_credentials_everywhere() {
        let url = "redis://acct:hunter2@203.0.113.7:6379/0";
        let mut event = Event {
            message: Some(format!("connect to {url} failed")),
            logentry: Some(LogEntry {
                message: "connect to %s".into(),
                params: vec![Value::String(url.into())],
            }),
            ..Event::default()
        };
        event.exception.values.push(Exception {
            value: Some(format!("error sending to {url}")),
            ..Exception::default()
        });
        event.breadcrumbs.values.push(Breadcrumb {
            message: Some(url.to_owned()),
            data: [(
                "nested".to_owned(),
                Value::Array(vec![Value::String(url.into())]),
            )]
            .into(),
            ..Breadcrumb::default()
        });
        event.tags.insert("broker".into(), url.to_owned());
        event.contexts.insert(
            "Rust Tracing Fields".into(),
            Context::Other([("error".to_owned(), Value::String(format!("Err({url})")))].into()),
        );
        event
            .extra
            .insert("upstream".into(), Value::String(url.into()));

        let scrubbed = scrub(event).expect("event is kept");
        let text = format!("{scrubbed:?}");
        assert!(!text.contains("hunter2"), "{text}");
        assert_eq!(
            scrubbed.message.as_deref(),
            Some("connect to redis://acct:***@203.0.113.7:6379/0 failed")
        );
    }
}
