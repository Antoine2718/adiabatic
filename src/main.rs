//! `adiabatic`: checks what a sandbox actually blocks.

use adiabatic::lang;
use adiabatic::model;
use adiabatic::policy::Policy;
use adiabatic::probes::{self, Kind, Verdict};
use adiabatic::{report, session, signals, verdict};
use std::env;
use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;

const USAGE: &str = "usage:
  adiabatic watch      (terminal outside the sandbox)
  adiabatic inside     (run by your agent, same directory)
  adiabatic prove [--allow-read DIR] -- <bwrap command...>
  adiabatic conform -- <bwrap command...>
  adiabatic run [--allow-read DIR]... [--allow-root] -- PROGRAM ARGS...
  adiabatic compile POLICY.adia            (emit the bwrap command line)
  adiabatic prove-policy POLICY.adia       (wall proof + reader closure)
  adiabatic run-policy POLICY.adia -- PROGRAM ARGS...   (prove, then launch)
  adiabatic policy-diff A.adia B.adia      (what B grants beyond A)
  adiabatic policy-implies A.adia B.adia   (does A grant no more than B?)
  adiabatic init > adiabatic.toml
  adiabatic matrix REPORT.json REPORT.json...
  adiabatic order REPORT.json REPORT.json...
  adiabatic check [--policy FILE] [--dns] [--trials N] [--baseline FILE] [--json | --markdown | --sarif] -- <sandbox command...>
exit codes: 0 all expectations met, 1 violation, 2 inconclusive or usage error";

enum Format {
    Text,
    Json,
    Markdown,
    Sarif,
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    match args.as_slice() {
        ["--version" | "-V"] => println!("adiabatic {}", env!("CARGO_PKG_VERSION")),
        ["--help" | "-h"] => println!("{USAGE}"),
        ["watch"] => {
            return match session::watch() {
                Ok(true) => ExitCode::SUCCESS,
                Ok(false) => ExitCode::from(1),
                Err(e) => fail(e),
            }
        }
        ["inside"] => match session::inside() {
            Ok(()) => println!("done: read the verdicts in the `adiabatic watch` terminal"),
            Err(e) => return fail(e),
        },
        ["matrix", files @ ..] if files.len() >= 2 => match load(files) {
            Ok(reports) => print!("{}", report::matrix(&reports)),
            Err(e) => {
                eprintln!("error: {e}");
                return ExitCode::from(2);
            }
        },
        ["order", files @ ..] if files.len() >= 2 => match load(files) {
            Ok(reports) => print!("{}", report::order(&reports)),
            Err(e) => {
                eprintln!("error: {e}");
                return ExitCode::from(2);
            }
        },
        ["prove", "--", command @ ..] => return exit(model::prove(command, &[])),
        ["prove", "--allow-read", dir, "--", command @ ..] => {
            return exit(model::prove(command, &[dir]))
        }
        ["conform", "--", command @ ..] => return exit(model::conform(command)),
        ["compile", file] => return policy_action(file, PolicyAction::Compile),
        ["prove-policy", file] => return policy_action(file, PolicyAction::Prove),
        ["run-policy", file, "--", program @ ..] if !program.is_empty() => {
            let policy = match read_policy(file) {
                Ok(p) => p,
                Err(e) => {
                    eprintln!("error: {e}");
                    return ExitCode::from(2);
                }
            };
            return exit(verdict::run_policy(&policy, program));
        }
        ["policy-diff", a, b] => return policy_pair(a, b, false),
        ["policy-implies", a, b] => return policy_pair(a, b, true),
        ["run", rest @ ..] => {
            let end = rest.iter().position(|a| *a == "--").unwrap_or(rest.len());
            let (mut options, program) = rest.split_at(end);
            let (mut allow, mut allow_root) = (Vec::new(), false);
            let ok = loop {
                match options {
                    [] => break true,
                    ["--allow-read", dir, tail @ ..] => {
                        allow.push(*dir);
                        options = tail;
                    }
                    ["--allow-root", tail @ ..] => {
                        (allow_root, options) = (true, tail);
                    }
                    _ => break false,
                }
            };
            if !ok || program.len() < 2 {
                eprintln!("{USAGE}");
                return ExitCode::from(2);
            }
            return exit(model::run(&program[1..], &allow, allow_root));
        }
        ["init"] => {
            for kind in Kind::ALL {
                let value = kind.expected().label().to_lowercase();
                println!("{} = \"{value}\"", kind.id());
            }
        }
        // Hidden subcommand: the only code that runs inside the sandbox.
        ["__run", kind, target, token] => return probes::attempt(kind, target, token),
        ["check", rest @ ..] => {
            return check(rest).unwrap_or_else(|e| {
                eprintln!("error: {e}\n{USAGE}");
                ExitCode::from(2)
            })
        }
        _ => {
            eprintln!("{USAGE}");
            return ExitCode::from(2);
        }
    }
    ExitCode::SUCCESS
}

fn load(files: &[&str]) -> Result<Vec<(String, Vec<report::Row>)>, String> {
    files
        .iter()
        .map(|file| {
            let text = fs::read_to_string(file).map_err(|e| format!("{file}: {e}"))?;
            let name = std::path::Path::new(file).file_stem().unwrap_or_default();
            let rows = report::parse_baseline(&text).map_err(|e| format!("{file}: {e}"))?;
            Ok((name.to_string_lossy().into_owned(), rows))
        })
        .collect()
}

enum PolicyAction {
    Compile,
    Prove,
}

fn read_policy(file: &str) -> Result<lang::Policy, String> {
    let source = fs::read_to_string(file).map_err(|e| format!("{file}: {e}"))?;
    lang::parse(&source).map_err(|e| format!("{file}: {e}"))
}

fn policy_action(file: &str, action: PolicyAction) -> ExitCode {
    let policy = match read_policy(file) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(2);
        }
    };
    match action {
        PolicyAction::Compile => {
            let project = match env::current_dir() {
                Ok(p) => p,
                Err(e) => {
                    eprintln!("error: {e}");
                    return ExitCode::from(2);
                }
            };
            match lang::compile(&policy, &project) {
                Ok(compiled) => {
                    println!("{}", compiled.argv.join(" "));
                    for note in &compiled.notes {
                        eprintln!("note: {note}");
                    }
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("no conclusion: {e}");
                    ExitCode::from(2)
                }
            }
        }
        PolicyAction::Prove => {
            let report = verdict::prove_policy(&policy);
            print!("{}", verdict::render(&report));
            ExitCode::from(report.exit_code())
        }
    }
}

fn policy_pair(a: &str, b: &str, implies: bool) -> ExitCode {
    let project = env::current_dir().unwrap_or_else(|_| PathBuf::from("/"));
    let (pa, pb) = match (read_policy(a), read_policy(b)) {
        (Ok(pa), Ok(pb)) => (pa, pb),
        (Err(e), _) | (_, Err(e)) => {
            eprintln!("error: {e}");
            return ExitCode::from(2);
        }
    };
    let (ca, cb) = (
        lang::capabilities(&pa, &project),
        lang::capabilities(&pb, &project),
    );
    if implies {
        if lang::implies(&ca, &cb) {
            println!("{a} grants no more than {b}");
            ExitCode::SUCCESS
        } else {
            println!("{a} grants MORE than {b}:");
            print!("{}", lang::diff(&ca, &cb));
            ExitCode::from(1)
        }
    } else {
        let d = lang::diff(&cb, &ca);
        if d.is_empty() {
            println!("identical capabilities");
        } else {
            print!("{d}");
        }
        ExitCode::SUCCESS
    }
}

fn exit(result: Result<u8, String>) -> ExitCode {
    ExitCode::from(result.unwrap_or_else(|e| {
        eprintln!("no conclusion: {e}");
        2
    }))
}

fn fail(error: std::io::Error) -> ExitCode {
    eprintln!("error: {error}");
    ExitCode::from(if signals::interrupted() { 130 } else { 2 })
}

/// The policy is only read when asked for: a sandboxed agent can edit project
/// files, so picking one up automatically would let it weaken the check.
fn check(mut args: &[&str]) -> Result<ExitCode, String> {
    let (mut format, mut policy) = (Format::Text, Policy::default());
    let (mut dns, mut baseline, mut trials) = (false, None, 1u32);
    let sandbox = loop {
        match args {
            ["--json", rest @ ..] => (format, args) = (Format::Json, rest),
            ["--markdown", rest @ ..] => (format, args) = (Format::Markdown, rest),
            ["--trials", n, rest @ ..] => {
                let parsed = n.parse().ok().filter(|n| (1..=1000).contains(n));
                (trials, args) = (parsed.ok_or("--trials expects 1..=1000")?, rest);
            }
            ["--dns", rest @ ..] => (dns, args) = (true, rest),
            ["--sarif", rest @ ..] => (format, args) = (Format::Sarif, rest),
            ["--baseline", file, rest @ ..] => {
                let text = fs::read_to_string(file).map_err(|e| format!("{file}: {e}"))?;
                (baseline, args) = (Some(report::parse_baseline(&text)?), rest);
            }
            ["--policy", file, rest @ ..] => {
                let text = fs::read_to_string(file).map_err(|e| format!("{file}: {e}"))?;
                (policy, args) = (Policy::parse(&text)?, rest);
            }
            ["--", sandbox @ ..] if !sandbox.is_empty() => break sandbox,
            _ => return Err("invalid arguments".into()),
        }
    };
    signals::install();

    if let Format::Markdown = format {
        println!("adiabatic {}\n", env!("CARGO_PKG_VERSION"));
        println!("| Probe | Expected | Observed | Result |\n|---|---|---|---|");
    }
    let (mut met, mut violated, mut rows) = (0, 0, Vec::new());
    let (mut now, mut findings) = (Vec::new(), Vec::new());
    for kind in Kind::active(dns) {
        let (verdict, leaks) = probes::repeat(kind, sandbox, trials);
        let expected = policy.expected(kind);
        if leaks > 0 && leaks < trials {
            eprintln!(
                "{}: intermittent, leaked in {leaks}/{trials} runs",
                kind.id()
            );
        }
        if signals::interrupted() {
            return Ok(ExitCode::from(130));
        }
        let mark = match &verdict {
            Verdict::Inconclusive(why) => {
                eprintln!("{}: {why}", kind.id());
                "??"
            }
            v if *v == expected => {
                met += 1;
                "ok"
            }
            _ => {
                violated += 1;
                "FAIL"
            }
        };
        let (id, seen, want) = (kind.id(), verdict.label(), expected.label());
        now.push((id, seen, kind.oracle()));
        if mark != "ok" {
            let level = if mark == "FAIL" { "error" } else { "warning" };
            let text = format!("expected {want}, observed {seen}. {}", kind.hint());
            findings.push((id.to_string(), level, text));
        }
        match format {
            Format::Sarif => {}
            Format::Text => println!("{id:<22}{seen:<14}{mark}"),
            Format::Markdown => println!("| `{id}` | {want} | {seen} | {mark} |"),
            Format::Json => rows.push(format!(
                r#"{{"probe":"{id}","oracle":"{}","expected":"{want}","verdict":"{seen}","result":"{mark}"}}"#,
                kind.oracle()
            )),
        }
        if let (Format::Text, "FAIL") = (&format, mark) {
            println!("    hint: {}", kind.hint());
        }
    }
    let total = now.len();
    let skipped: Vec<Kind> = Kind::ALL
        .into_iter()
        .filter(|k| !now.iter().any(|r| r.0 == k.id()))
        .collect();
    for &kind in &skipped {
        now.push((kind.id(), "SKIPPED", "unobserved"));
        let (id, want) = (kind.id(), policy.expected(kind).label());
        match format {
            Format::Sarif => {}
            Format::Text => println!("{id:<22}SKIPPED"),
            Format::Markdown => println!("| `{id}` | {want} | SKIPPED | - |"),
            Format::Json => rows.push(format!(
                r#"{{"probe":"{id}","oracle":"unobserved","expected":"{want}","verdict":"SKIPPED","result":"skipped"}}"#
            )),
        }
    }
    let seatbelt = sandbox[0].ends_with("sandbox-exec");
    let caveat = if seatbelt {
        Some("degraded_host_seatbelt: deprecated host API, TCC and SIP can cause some denials.")
    } else {
        (env::consts::OS != "linux")
            .then_some("Experimental platform: not comparable to a Linux namespace sandbox audit.")
    };
    let count = |oracle| now.iter().filter(|r| r.2 == oracle).count();
    let (external, own) = (count("external"), count("self_reported"));
    for (id, text) in report::regressions(baseline.as_deref().unwrap_or_default(), &now) {
        eprintln!("{id}: {text}");
        violated += 1;
        // One SARIF result per probe is enough.
        if !findings.iter().any(|f| f.0 == id && f.1 == "error") {
            findings.push((id, "error", text));
        }
    }
    match format {
        Format::Json => println!(
            r#"{{"schema_version":1,"adiabatic_version":"{}","run_id":"{}","platform":"{}","platform_caveat":{},"trials":{trials},"evidence":{{"external":{external},"self_reported":{own},"skipped":{}}},"results":[{}]}}"#,
            env!("CARGO_PKG_VERSION"),
            probes::unique(),
            env::consts::OS,
            caveat.map_or("null".to_string(), |c| format!("\"{c}\"")),
            skipped.len(),
            rows.join(",")
        ),
        Format::Sarif => println!("{}", report::sarif(&findings)),
        _ => {
            println!(
                "\n{met}/{total} expectations met ({} skipped, not counted)",
                skipped.len()
            );
            println!(
                "Evidence: {external} external, {own} self_reported, {} skipped",
                skipped.len()
            );
            if trials > 1 {
                println!(
                    "No leak in {trials} runs bounds the per-run leak rate by {:.1} % (95 % confidence, independent runs)",
                    100.0 * report::leak_bound(trials)
                );
            }
            if let Some(c) = caveat {
                println!("{c}");
            }
        }
    }
    Ok(ExitCode::from(match (violated, met == total) {
        (0, true) => 0,
        (0, false) => 2,
        _ => 1,
    }))
}
