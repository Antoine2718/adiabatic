//! Baseline comparison and SARIF export.

/// Extracts (probe, verdict) pairs from a report written by `--json`.
pub fn parse_baseline(text: &str) -> Result<Vec<(String, String)>, String> {
    let field = |row: &str, key: &str| {
        let (_, rest) = row.split_once(&format!("\"{key}\":\""))?;
        Some(rest.split_once('"')?.0.to_string())
    };
    text.split('{')
        .skip(1)
        .map(|row| Some((field(row, "probe")?, field(row, "verdict")?)))
        .collect::<Option<Vec<_>>>()
        .filter(|rows| !rows.is_empty())
        .ok_or_else(|| "the baseline is not a `skulker check --json` report".to_string())
}

/// What was blocked before and is not shown to be blocked now, skipped probes included.
pub fn regressions(baseline: &[(String, String)], now: &[(&str, &str)]) -> Vec<(String, String)> {
    baseline
        .iter()
        // Gaining the right to write in the project is not a loosening.
        .filter(|(id, before)| before == "BLOCKED" && id != "write-project")
        .filter_map(|(id, _)| {
            let after = now.iter().find(|(n, _)| n == id).map_or("not run", |r| r.1);
            (after != "BLOCKED").then(|| (id.clone(), format!("regression: BLOCKED -> {after}")))
        })
        .collect()
}

/// Minimal SARIF 2.1.0. Code scanning needs a file location, so results point to the policy.
pub fn sarif(findings: &[(String, &str, String)]) -> String {
    let results: Vec<String> = findings
        .iter()
        .map(|(id, level, text)| {
            format!(
                r#"{{"ruleId":"{id}","level":"{level}","message":{{"text":"{text}"}},"locations":[{{"physicalLocation":{{"artifactLocation":{{"uri":"skulker.toml"}},"region":{{"startLine":1}}}}}}]}}"#
            )
        })
        .collect();
    format!(
        r#"{{"version":"2.1.0","runs":[{{"tool":{{"driver":{{"name":"skulker"}}}},"results":[{}]}}]}}"#,
        results.join(",")
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loosening_and_skipping_are_regressions() {
        let base = parse_baseline(
            r#"[{"probe":"a","verdict":"BLOCKED"},{"probe":"b","verdict":"BLOCKED"},{"probe":"c","verdict":"ALLOWED"}]"#,
        )
        .unwrap();
        assert_eq!(regressions(&base, &[("a", "ALLOWED")]).len(), 2);
        assert!(regressions(&base, &[("a", "BLOCKED"), ("b", "BLOCKED")]).is_empty());
        assert!(parse_baseline("[]").is_err());
        let ro = [("write-project".to_string(), "BLOCKED".to_string())];
        assert!(regressions(&ro, &[("write-project", "ALLOWED")]).is_empty());
    }
}
