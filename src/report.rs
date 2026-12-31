//! Baseline comparison and SARIF export.

/// One probe of a report written by `--json`.
pub struct Row {
    pub probe: String,
    pub verdict: String,
    pub oracle: String,
}

pub fn parse_baseline(text: &str) -> Result<Vec<Row>, String> {
    if !text.contains("\"schema_version\":1,") {
        return Err("unsupported report: regenerate it with `skulker check --json`".into());
    }
    let field = |row: &str, key: &str| {
        let (_, rest) = row.split_once(&format!("\"{key}\":\""))?;
        Some(rest.split_once('"')?.0.to_string())
    };
    text.split('{')
        .filter(|chunk| chunk.contains("\"probe\":"))
        .map(|chunk| {
            Some(Row {
                probe: field(chunk, "probe")?,
                verdict: field(chunk, "verdict")?,
                oracle: field(chunk, "oracle")?,
            })
        })
        .collect::<Option<Vec<_>>>()
        .filter(|rows| !rows.is_empty())
        .ok_or_else(|| "malformed report".to_string())
}

/// Loosened confinement, and silently weakened evidence.
/// `now` holds (probe, verdict, oracle) triples.
pub fn regressions(baseline: &[Row], now: &[(&str, &str, &str)]) -> Vec<(String, String)> {
    baseline
        .iter()
        .filter(|row| row.verdict != "SKIPPED")
        .filter_map(|row| {
            let (verdict, oracle) = now
                .iter()
                .find(|n| n.0 == row.probe)
                .map_or(("SKIPPED", "unobserved"), |n| (n.1, n.2));
            // Gaining the right to write in the project is not a loosening.
            let loosened =
                row.verdict == "BLOCKED" && verdict != "BLOCKED" && row.probe != "write-project";
            let message = if loosened {
                format!("regression: BLOCKED -> {verdict}")
            } else if verdict == "SKIPPED" {
                "evidence lost: the probe is no longer run".to_string()
            } else if row.oracle == "external" && oracle != "external" {
                format!("evidence downgraded: external -> {oracle}")
            } else {
                return None;
            };
            Some((row.probe.clone(), message))
        })
        .collect()
}

/// Side-by-side Markdown table of several reports. `*` marks self-reported evidence.
pub fn matrix(reports: &[(String, Vec<Row>)]) -> String {
    let mut probes: Vec<&str> = Vec::new();
    for row in reports.iter().flat_map(|r| &r.1) {
        if !probes.contains(&row.probe.as_str()) {
            probes.push(&row.probe);
        }
    }
    let line = |first: &str, cells: Vec<String>| format!("| {first} | {} |\n", cells.join(" | "));
    let mut out = line("Probe", reports.iter().map(|r| r.0.clone()).collect());
    out += &line("---", reports.iter().map(|_| "---".to_string()).collect());
    for probe in probes {
        let cells = reports.iter().map(|(_, rows)| {
            rows.iter()
                .find(|r| r.probe == probe)
                .map_or("-".to_string(), |r| {
                    let star = if r.oracle == "self_reported" { "*" } else { "" };
                    format!("{}{star}", r.verdict)
                })
        });
        out += &line(&format!("`{probe}`"), cells.collect());
    }
    out + "\n`*` relies on the probe's own report.\n"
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

    const BASE: &str = r#"{"schema_version":1,"results":[{"probe":"a","oracle":"external","verdict":"BLOCKED"},{"probe":"b","oracle":"external","verdict":"ALLOWED"}]}"#;

    #[test]
    fn loosening_and_lost_evidence_are_regressions() {
        let base = parse_baseline(BASE).unwrap();
        let loose = [
            ("a", "ALLOWED", "external"),
            ("b", "ALLOWED", "self_reported"),
        ];
        assert_eq!(regressions(&base, &loose).len(), 2);
        assert_eq!(regressions(&base, &[("a", "BLOCKED", "external")]).len(), 1);
        assert!(parse_baseline("[]").is_err());
    }

    #[test]
    fn matrix_has_one_column_per_report() {
        let report = || parse_baseline(BASE).unwrap();
        let table = matrix(&[("x".into(), report()), ("y".into(), report())]);
        assert!(table.contains("| `a` | BLOCKED | BLOCKED |"));
    }
}
