//! Check operator-facing environment names against a materialized ControlConfig.

use figment::Figment;
use figment::providers::{Format as _, Toml};
use proxyx_control::config::ControlConfig;

#[test]
fn documented_control_variables_address_real_settings() -> anyhow::Result<()> {
    let config: ControlConfig = Figment::new()
        .merge(Toml::string(
            "[clickhouse]\nurl = 'http://localhost:8123'\n\
             [capture_store.opensearch]\nurl = 'http://localhost:9200'",
        ))
        .extract()?;
    let model = serde_json::to_value(config)?;
    let reference = include_str!("../../../docs/configuration.md");
    let mut section = "";
    let mut checked = std::collections::BTreeSet::new();
    for line in reference.lines() {
        if line.starts_with("## ") || line.starts_with("### ") {
            section = match line {
                "### `[clickhouse]`" => "clickhouse.",
                "### `[capture_store.opensearch]`" => "capture_store.opensearch.",
                "## Control plane" | "### Traffic view exports" => "",
                _ => "unrelated",
            };
        }
        if section == "unrelated" || !line.starts_with("| `") {
            continue;
        }
        let mut cells = line.split('|').skip(1).map(str::trim);
        let keys = cells.next().expect("key cell");
        let variables = cells.next().expect("environment cell");
        if variables == "table in the file" || keys == "`local_single_node`" {
            // Index settings are TOML-only. The migration command reads its own switch.
            continue;
        }
        let prefix = section
            .trim_end_matches('.')
            .replace('.', "__")
            .to_uppercase();
        let mut names = variables.split('`').skip(1).step_by(2);
        for key in keys.split('`').skip(1).step_by(2) {
            let path = format!("{section}{}", key.trim_end_matches(".*"));
            let mut value = &model;
            for field in path.split('.') {
                value = value
                    .get(field)
                    .unwrap_or_else(|| panic!("unknown setting {path}"));
            }
            if let Some(name) = names.next() {
                let expanded = name.replace("..__", &format!("PROXYX_CONTROL_{prefix}__"));
                let expected = path.replace('.', "__").to_uppercase();
                assert_eq!(
                    expanded.trim_end_matches("__*"),
                    format!("PROXYX_CONTROL_{expected}")
                );
            } else {
                assert!(
                    variables.ends_with("and so on"),
                    "missing variable for {path}"
                );
            }
            checked.insert(path);
        }
        assert!(names.next().is_none(), "extra variable: {variables}");
    }
    for (prefix, value) in [
        ("", &model),
        ("http.", &model["http"]),
        ("clickhouse.", &model["clickhouse"]),
        (
            "capture_store.opensearch.",
            &model["capture_store"]["opensearch"],
        ),
    ] {
        for field in value.as_object().expect("configuration table").keys() {
            let path = format!("{prefix}{field}");
            // Separate tables, legacy broker alias, and a file-only map.
            if matches!(
                path.as_str(),
                "ca" | "clickhouse"
                    | "http"
                    | "capture_store"
                    | "redpanda"
                    | "capture_store.opensearch.index_settings"
            ) {
                continue;
            }
            assert!(
                checked.contains(&path),
                "undocumented control setting {path}"
            );
        }
    }
    Ok(())
}
