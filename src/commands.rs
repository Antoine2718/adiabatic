//! The commands that work on `.adia` policies.

use adiabatic::lang::{self, Mode, Policy, Rule};
use adiabatic::{model, observe, trace, verdict};
use std::fs::{self, OpenOptions};
use std::io::Write as _;
use std::path::{Path, PathBuf};

type Outcome = Result<u8, String>;

fn project() -> Result<PathBuf, String> {
    std::env::current_dir().map_err(|e| format!("current directory: {e}"))
}

fn read(file: &str) -> Result<Policy, String> {
    let text = fs::read_to_string(file).map_err(|e| format!("{file}: {e}"))?;
    lang::parse(&text).map_err(|e| format!("{file}: {e}"))
}

/// Reads a policy to apply it. The agent must not be able to edit its own policy, so the
/// file is read-only inside whenever it lies in a tree the agent writes.
fn read_sealed(file: &str, project: &Path) -> Result<Policy, String> {
    let mut policy = read(file)?;
    let path = fs::canonicalize(file).map_err(|e| format!("{file}: {e}"))?;
    let path = path.to_string_lossy();
    if lang::surface(&policy, project)?.writes(&path) {
        policy.rules.push(Rule {
            mode: Mode::ReadOnly,
            path: path.into_owned(),
        });
    }
    Ok(policy)
}

pub fn compile(file: &str) -> Outcome {
    let project = project()?;
    let compiled = lang::compile(&read_sealed(file, &project)?, &project)?;
    println!("{}", compiled.argv.join(" "));
    compiled
        .notes
        .iter()
        .for_each(|note| eprintln!("note: {note}"));
    Ok(0)
}

pub fn prove(file: &str) -> Outcome {
    let project = project()?;
    model::places()?;
    let report = verdict::prove_policy(&read_sealed(file, &project)?, &project);
    print!("{}", verdict::render(&report, &project));
    Ok(report.exit_code())
}

pub fn run(file: &str, program: &[&str], allow_root: bool) -> Outcome {
    let project = project()?;
    model::places()?;
    verdict::run_policy(&read_sealed(file, &project)?, &project, program, allow_root)
}

pub fn diff(old: &str, new: &str) -> Outcome {
    let (old, new, project) = (read(old)?, read(new)?, project()?);
    let wider = lang::widenings(&new, &old, &project)?;
    let stricter = lang::widenings(&old, &new, &project)?;
    wider
        .iter()
        .for_each(|change| println!("wider     {change}"));
    // Seen from the old policy, so each arrow reads from new to old.
    stricter
        .iter()
        .for_each(|change| println!("stricter  (undone by) {change}"));
    if wider.is_empty() && stricter.is_empty() {
        println!("same");
    }
    Ok(0)
}

/// For continuous integration: fails when `new` allows more, or promises less.
pub fn gate(base: &str, new: &str) -> Outcome {
    let changes = lang::widenings(&read(new)?, &read(base)?, &project()?)?;
    if changes.is_empty() {
        println!("GATE OK      {new} is at least as strict as {base}");
        return Ok(0);
    }
    println!("GATE FAILED  {new} needs a human decision:");
    changes.iter().for_each(|change| println!("  {change}"));
    println!("replay: adiabatic policy-gate {base} {new}");
    Ok(1)
}

pub fn merge(a: &str, b: &str) -> Outcome {
    let (one, two, project) = (read(a)?, read(b)?, project()?);
    let merged = lang::merge(&one, &two, &project)?;
    for (file, side) in [(a, &one), (b, &two)] {
        for lost in lang::widenings(side, &merged, &project)? {
            println!("// {file} loses: {lost}");
        }
    }
    print!("{}", lang::print(&merged));
    Ok(0)
}

/// Splits `OPTIONS -- COMMAND`. Every option here takes a value, except `flags`.
struct Options<'a> {
    values: Vec<(&'a str, &'a str)>,
    flags: Vec<&'a str>,
    rest: Vec<&'a str>,
    command: &'a [&'a str],
}

fn options<'a>(args: &'a [&'a str], known: &[&str], flags: &[&str]) -> Result<Options<'a>, String> {
    let split = args
        .iter()
        .position(|a| *a == "--")
        .ok_or("write -- before the command to trace")?;
    let (mut before, command) = (&args[..split], &args[split + 1..]);
    if command.is_empty() {
        return Err("no command after --".into());
    }
    let mut found = Options {
        values: vec![],
        flags: vec![],
        rest: vec![],
        command,
    };
    while let [first, tail @ ..] = before {
        before = tail;
        if flags.contains(first) {
            found.flags.push(first);
        } else if known.contains(first) {
            let [value, tail @ ..] = before else {
                return Err(format!("{first} needs a value"));
            };
            found.values.push((first, value));
            before = tail;
        } else if first.starts_with('-') {
            return Err(format!("unknown option {first}"));
        } else {
            found.rest.push(first);
        }
    }
    Ok(found)
}

pub fn observe(args: &[&str]) -> Outcome {
    let options = options(args, &["--as", "--json"], &["--all"])?;
    let [file] = options.rest[..] else {
        return Err("give one policy: adiabatic observe POLICY.adia -- make test".into());
    };
    let value = |name| options.values.iter().find(|v| v.0 == name).map(|v| v.1);
    let project = project()?;
    let policy = read_sealed(file, &project)?;
    let reader = observe::pick(&policy, value("--as"))?;
    let trace = trace::record(options.command, &project)?;
    let found = observe::compare(&policy, reader, &trace, &project)?;
    // On stderr: stdout belongs to the observed command.
    let all = options.flags.contains(&"--all");
    eprint!(
        "{}",
        observe::render(&found, &trace, options.command, &project, all)
    );
    if let Some(path) = value("--json") {
        let text = observe::json(&found, &trace, options.command, &reader.name, &project);
        fs::write(path, text + "\n").map_err(|e| format!("{path}: {e}"))?;
    }
    Ok(found.verdict().1)
}

pub fn learn(args: &[&str]) -> Outcome {
    let options = options(args, &["--agent-writes", "--to"], &[])?;
    if let Some(extra) = options.rest.first() {
        return Err(format!(
            "unexpected `{extra}`: adiabatic learn -- make test"
        ));
    }
    let value = |name| {
        options
            .values
            .iter()
            .filter(move |v| v.0 == name)
            .map(|v| v.1.to_string())
    };
    let mut trees: Vec<String> = value("--agent-writes").collect();
    if trees.is_empty() {
        trees.push("./".into());
    }
    let file = value("--to").next().unwrap_or("agent.adia".into());
    if Path::new(&file).exists() {
        return Err(format!(
            "{file} already exists: choose another name with --to FILE"
        ));
    }
    let project = project()?;
    let trace = trace::record(options.command, &project)?;
    let text = observe::learn(&trace, options.command, &trees, &project)?;
    lang::parse(&text).map_err(|e| format!("internal error in the drafted policy: {e}"))?;
    let created = OpenOptions::new().write(true).create_new(true).open(&file);
    let written = created.and_then(|mut f| f.write_all(text.as_bytes()));
    written.map_err(|e| format!("{file}: {e}"))?;
    eprintln!("\nwrote {file}. Read it, then: adiabatic prove-policy {file}");
    if trace.exit != 0 {
        eprintln!(
            "warning: the command failed (exit {}), so this is only what it did before",
            trace.exit
        );
    }
    Ok(0)
}
