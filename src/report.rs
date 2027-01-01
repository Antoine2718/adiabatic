//! Baseline comparison and SARIF export.

/// One probe of a report written by `--json`.
pub struct Row {
    pub probe: String,
    pub verdict: String,
    pub oracle: String,
}

pub fn parse_baseline(text: &str) -> Result<Vec<Row>, String> {
    if !text.contains("\"schema_version\":1,") {
        return Err("unsupported report: regenerate it with `adiabatic check --json`".into());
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
                r#"{{"ruleId":"{id}","level":"{level}","message":{{"text":"{text}"}},"locations":[{{"physicalLocation":{{"artifactLocation":{{"uri":"adiabatic.toml"}},"region":{{"startLine":1}}}}}}]}}"#
            )
        })
        .collect();
    format!(
        r#"{{"version":"2.1.0","runs":[{{"tool":{{"driver":{{"name":"adiabatic"}}}},"results":[{}]}}]}}"#,
        results.join(",")
    )
}

/// One-sided 95 % upper bound on the per-run leak probability after `trials`
/// independent runs without a leak: solve (1 - p)^n = 0.05.
pub fn leak_bound(trials: u32) -> f64 {
    1.0 - 0.05_f64.powf(1.0 / f64::from(trials))
}

/// Inclusion between observed allowed sets. Smaller is stricter.
#[derive(Debug, PartialEq)]
pub enum Relation {
    Equivalent,
    Stricter,
    Looser,
    Incomparable,
    Undetermined,
}

fn verdict_of<'a>(rows: &'a [Row], probe: &str) -> &'a str {
    rows.iter()
        .find(|r| r.probe == probe)
        .map_or("SKIPPED", |r| &r.verdict)
}

/// Relation of `a` to `b`, with the witnesses allowed only by `a`, then only by `b`.
/// `write-project` measures usability, not confinement, so it is left out.
pub fn compare<'a>(a: &'a [Row], b: &'a [Row]) -> (Relation, Vec<&'a str>, Vec<&'a str>) {
    let mut probes: Vec<&str> = a.iter().chain(b).map(|r| r.probe.as_str()).collect();
    probes.sort_unstable();
    probes.dedup();
    let (mut only_a, mut only_b, mut unknown) = (Vec::new(), Vec::new(), false);
    for probe in probes.into_iter().filter(|p| *p != "write-project") {
        match (verdict_of(a, probe), verdict_of(b, probe)) {
            ("ALLOWED", "BLOCKED") => only_a.push(probe),
            ("BLOCKED", "ALLOWED") => only_b.push(probe),
            ("ALLOWED", "ALLOWED") | ("BLOCKED", "BLOCKED") | ("SKIPPED", "SKIPPED") => {}
            _ => unknown = true,
        }
    }
    let relation = match (only_a.is_empty(), only_b.is_empty()) {
        (false, false) => Relation::Incomparable,
        _ if unknown => Relation::Undetermined,
        (false, true) => Relation::Looser,
        (true, false) => Relation::Stricter,
        (true, true) => Relation::Equivalent,
    };
    (relation, only_a, only_b)
}

/// Pairwise relations between reports. Deliberately not a score.
pub fn order(reports: &[(String, Vec<Row>)]) -> String {
    let mut out = String::new();
    for (i, (x, a)) in reports.iter().enumerate() {
        for (y, b) in &reports[i + 1..] {
            let (relation, only_a, only_b) = compare(a, b);
            out += &format!("{x} vs {y}: {x} is {relation:?}\n");
            for (name, witnesses) in [(x, only_a), (y, only_b)] {
                if !witnesses.is_empty() {
                    out += &format!("    only {name} allows: {}\n", witnesses.join(", "));
                }
            }
        }
    }
    out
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

    fn rows(list: &[(&str, &str)]) -> Vec<Row> {
        list.iter()
            .map(|(p, v)| Row {
                probe: p.to_string(),
                verdict: v.to_string(),
                oracle: "external".into(),
            })
            .collect()
    }

    #[test]
    fn configurations_are_partially_ordered() {
        let a = rows(&[("x", "ALLOWED"), ("y", "BLOCKED")]);
        let b = rows(&[("x", "BLOCKED"), ("y", "ALLOWED")]);
        let strict = rows(&[("x", "BLOCKED"), ("y", "BLOCKED")]);
        let unsure = rows(&[("x", "INCONCLUSIVE"), ("y", "BLOCKED")]);
        assert_eq!(compare(&a, &b).0, Relation::Incomparable);
        assert_eq!(compare(&strict, &a).0, Relation::Stricter);
        assert_eq!(compare(&unsure, &strict).0, Relation::Undetermined);
    }

    #[test]
    fn fifty_nine_clean_runs_bound_the_leak_rate_below_five_percent() {
        assert!(leak_bound(59) < 0.05 && leak_bound(58) > 0.05);
    }
}
