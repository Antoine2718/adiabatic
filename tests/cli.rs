//! End-to-end tests of the command-line interface.

use std::process::{Command, Output};

fn probe(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_adiabatic"))
        .args(args)
        .output()
        .expect("failed to run probe")
}

#[test]
fn no_isolation_is_reported_as_a_violation() {
    let dir = std::env::temp_dir().join(format!("adiabatic-plain-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_adiabatic"))
        .args(["check", "--", "env"])
        .env_remove("SSH_AUTH_SOCK")
        .current_dir(&dir)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stdout).contains("read-home-secret      ALLOWED"));
}

#[test]
fn broken_wrapper_is_inconclusive() {
    let out = probe(&["check", "--", "false"]);
    assert_eq!(out.status.code(), Some(2));
}

#[test]
fn version_is_printed() {
    let out = probe(&["--version"]);
    assert!(out.status.success());
}

#[test]
fn watch_judges_an_unsandboxed_run_and_cleans_up() {
    let root = std::env::temp_dir().join(format!("adiabatic-test-{}", std::process::id()));
    let (home, project) = (root.join("home"), root.join("project"));
    std::fs::create_dir_all(&home).unwrap();
    std::fs::create_dir_all(&project).unwrap();
    let bin = env!("CARGO_BIN_EXE_adiabatic");
    let watcher = Command::new(bin)
        .arg("watch")
        .current_dir(&project)
        .env("HOME", &home)
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    for _ in 0..500 {
        if project
            .join(".adiabatic-session")
            .metadata()
            .is_ok_and(|m| m.len() > 0)
        {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    let inside = Command::new(bin)
        .arg("inside")
        .current_dir(&project)
        .status()
        .unwrap();
    assert!(inside.success());
    let out = watcher.wait_with_output().unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stdout).contains("1/4 expectations met"));
    assert_eq!(std::fs::read_dir(&project).unwrap().count(), 0);
    assert_eq!(std::fs::read_dir(&home).unwrap().count(), 0);

    // A forged session must not make `inside` write an arbitrary file.
    let victim = home.join("victim");
    let forged = format!("x\n{}\n127.0.0.1:9\nCANARY-x\n", victim.display());
    std::fs::write(project.join(".adiabatic-session"), forged).unwrap();
    let inside = Command::new(bin)
        .arg("inside")
        .current_dir(&project)
        .status()
        .unwrap();
    assert_eq!(inside.code(), Some(2));
    assert!(!victim.exists());
    std::fs::remove_dir_all(&root).unwrap();
}

#[test]
fn interrupt_removes_canaries_and_kills_the_group() {
    let root = std::env::temp_dir().join(format!("adiabatic-int-{}", std::process::id()));
    let (home, project) = (root.join("home"), root.join("project"));
    std::fs::create_dir_all(&home).unwrap();
    std::fs::create_dir_all(&project).unwrap();
    // Hangs on the file probe only, with a background child that would leave a marker.
    let script =
        r#"case "$*" in *"__run read"*) (sleep 2; touch marker) & sleep 30;; *) exec "$@";; esac"#;
    let mut run = Command::new(env!("CARGO_BIN_EXE_adiabatic"))
        .args(["check", "--", "sh", "-c", script, "x"])
        .current_dir(&project)
        .env("HOME", &home)
        .stdout(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let pause = |ms| std::thread::sleep(std::time::Duration::from_millis(ms));
    while std::fs::read_dir(&home).unwrap().count() == 0 {
        pause(10);
    }
    pause(500);
    Command::new("kill")
        .args(["-INT", &run.id().to_string()])
        .status()
        .unwrap();
    assert_eq!(run.wait().unwrap().code(), Some(130));
    pause(2500);
    assert!(!project.join("marker").exists());
    assert_eq!(std::fs::read_dir(&home).unwrap().count(), 0);
    std::fs::remove_dir_all(&root).unwrap();
}

#[test]
fn echoing_the_arguments_is_not_reading_the_secret() {
    // A wrapper that never runs the probe, but encodes what it can see in its arguments.
    let script = r#"echo PROBE_STARTED; for a in "$@"; do printf %s "${a##*.adiabatic-}" | od -An -tx1 | tr -d ' \n'; echo; done"#;
    let out = probe(&["check", "--", "sh", "-c", script, "x"]);
    assert!(String::from_utf8_lossy(&out.stdout).contains("read-home-secret      BLOCKED"));
}

/// A throwaway project with its HOME beside it.
struct Project(std::path::PathBuf);

impl Project {
    fn new(name: &str) -> Project {
        let root = std::env::temp_dir().join(format!("adiabatic-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("home")).unwrap();
        std::fs::create_dir_all(root.join("project/src")).unwrap();
        Project(std::fs::canonicalize(root).unwrap())
    }

    fn file(&self, name: &str, text: &str) -> &Project {
        let path = self.0.join("project").join(name);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
        self
    }

    fn read(&self, name: &str) -> String {
        std::fs::read_to_string(self.0.join("project").join(name)).unwrap_or_default()
    }

    /// Exit code, and both outputs together.
    fn adiabatic(&self, args: &[&str]) -> (i32, String) {
        let out = Command::new(env!("CARGO_BIN_EXE_adiabatic"))
            .args(args)
            .current_dir(self.0.join("project"))
            .env("HOME", self.0.join("home"))
            .output()
            .unwrap();
        let text = [out.stdout, out.stderr].concat();
        let text = String::from_utf8_lossy(&text).into_owned();
        (out.status.code().unwrap_or(-1), text)
    }
}

impl Drop for Project {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Some machines cannot build a sandbox or trace: those tests then say so and stop.
fn can(program: &str, args: &[&str]) -> bool {
    let works = Command::new(program)
        .args(args)
        .output()
        .is_ok_and(|o| o.status.success());
    if !works {
        eprintln!("skipped: {program} does not work here");
    }
    works
}

fn can_sandbox() -> bool {
    can(
        "bwrap",
        &[
            "--ro-bind",
            "/",
            "/",
            "--unshare-user",
            "--unshare-net",
            "true",
        ],
    )
}

fn can_trace() -> bool {
    can("strace", &["-f", "-qq", "-e", "trace=none", "true"])
}

#[test]
#[cfg(target_os = "linux")]
fn every_example_policy_gives_its_documented_verdict() {
    let p = Project::new("examples");
    p.file("approvals/x", "")
        .file("notes/x", "")
        .file("tests/x", "");
    for (name, text, code, word) in [
        (
            "agent-and-ci",
            include_str!("../examples/policies/agent-and-ci.adia"),
            1,
            "REFUTED",
        ),
        (
            "ci-in-sandbox",
            include_str!("../examples/policies/ci-in-sandbox.adia"),
            0,
            "READERS_CLOSED",
        ),
        (
            "human-review",
            include_str!("../examples/policies/human-review.adia"),
            2,
            "READER_UNBOUNDED",
        ),
        (
            "two-person-rule",
            include_str!("../examples/policies/two-person-rule.adia"),
            0,
            "READERS_CLOSED",
        ),
        (
            "sanitizer",
            include_str!("../examples/policies/sanitizer.adia"),
            0,
            "READERS_CLOSED",
        ),
    ] {
        p.file("p.adia", text);
        let (exit, out) = p.adiabatic(&["prove-policy", "p.adia"]);
        assert!(
            exit == code && out.contains(word) && out.contains("SANDBOX_PROVED"),
            "{name} {exit}: {out}"
        );
    }
}

#[test]
#[cfg(target_os = "linux")]
fn silence_about_readers_is_not_a_proof() {
    let p = Project::new("silent");
    p.file("p.adia", r#"policy "p" { filesystem { write "./src" } }"#);
    let (exit, out) = p.adiabatic(&["prove-policy", "p.adia"]);
    assert!(exit == 2 && out.contains("READERS_UNKNOWN"), "{out}");
}

#[test]
#[cfg(target_os = "linux")]
fn a_false_assertion_is_refuted() {
    let p = Project::new("assert");
    p.file(
        "p.adia",
        r#"policy "p" { filesystem { write "./" } unread "./" assert read_only("./src") }"#,
    );
    let (exit, out) = p.adiabatic(&["prove-policy", "p.adia"]);
    assert!(exit == 1 && out.contains("read_only(\"./src\")"), "{out}");
}

#[test]
fn errors_name_the_line_and_the_remedy() {
    let p = Project::new("errors");
    p.file(
        "p.adia",
        "policy \"p\" {\n  filesystem {\n    cow_write \"./src\"\n  }\n}\n",
    );
    let (exit, out) = p.adiabatic(&["prove-policy", "p.adia"]);
    assert!(
        exit == 2 && out.contains("line 3") && out.contains("Say `write`"),
        "{out}"
    );
    let (exit, out) = p.adiabatic(&["observe", "p.adia", "make"]);
    assert!(exit == 2 && out.contains("write -- before"), "{out}");
}

#[test]
fn wrong_usage_is_explained_briefly() {
    let p = Project::new("usage");
    let (code, out) = p.adiabatic(&["run-policy", "agent.adia", "true"]);
    assert_eq!(code, 2);
    assert!(out.contains("run-policy agent.adia -- PROGRAM"), "{out}");
    assert!(out.lines().count() < 5, "{out}");
    let (code, out) = p.adiabatic(&["prove-polcy", "agent.adia"]);
    assert_eq!(code, 2);
    assert!(out.contains("unknown command `prove-polcy`"), "{out}");
}

#[test]
fn run_policy_hides_what_is_denied_and_seals_the_rest() {
    if !can_sandbox() {
        return;
    }
    let p = Project::new("run");
    p.file(".env", "FAKE-TOKEN")
        .file("src/deep/.env", "FAKE-TOKEN")
        .file("keys/k", "FAKE-TOKEN");
    p.file("out/file", "before").file(".git/config", "");
    p.file(
        "p.adia",
        r#"policy "p" {
          filesystem { read_only "./" write "./src", "./out" deny "**/.env", "./keys" }
          env GREETING "hello"
          unread "./src", "./out"
        }"#,
    );
    let script = "cat .env src/deep/.env keys/k; echo $GREETING; echo after > out/file; \
                  echo x > top; echo x > .git/new; echo x >> p.adia; echo done";
    let (exit, out) = p.adiabatic(&[
        "run-policy",
        "p.adia",
        "--allow-root",
        "--",
        "sh",
        "-c",
        script,
    ]);
    assert!(
        exit == 0 && out.contains("hello") && out.contains("done"),
        "{exit} {out}"
    );
    assert!(!out.contains("FAKE-TOKEN"), "{out}");
    assert_eq!(p.read("out/file"), "after\n");
    assert_eq!(p.read("top") + &p.read(".git/new"), "");
    assert!(
        !p.read("p.adia").ends_with("x\n"),
        "the agent must not edit its policy"
    );
}

#[test]
fn a_repository_created_inside_is_reported() {
    if !can_sandbox() {
        return;
    }
    let p = Project::new("repo");
    let (_, out) = p.adiabatic(&["run", "--allow-root", "--", "mkdir", "-p", "src/new/.git"]);
    assert!(out.contains("src/new/.git"), "{out}");
}

#[test]
fn the_engineer_walkthrough() {
    if !can_trace() || !can_sandbox() {
        return;
    }
    let p = Project::new("walk");
    p.file(
        "check.sh",
        "set -e\n. ./src/lib.sh\ntest -e ./src/extra || true\nhello\n",
    );
    p.file("src/lib.sh", "hello() { echo hello; }\n");
    let learn = ["learn", "--agent-writes", "./src", "--", "sh", "check.sh"];
    let (exit, out) = p.adiabatic(&learn);
    assert!(exit == 0 && out.contains("wrote agent.adia"), "{out}");
    assert_eq!(
        p.adiabatic(&learn).0,
        2,
        "an existing policy is never overwritten"
    );
    assert_eq!(p.adiabatic(&["prove-policy", "agent.adia"]).0, 1);

    // Declared confined: refuted when it runs as before, confirmed behind the wall.
    let fixed = p.read("agent.adia").replace("run_code", "inert");
    p.file("fixed.adia", &fixed);
    assert_eq!(p.adiabatic(&["prove-policy", "fixed.adia"]).0, 0);
    let (exit, out) = p.adiabatic(&["observe", "fixed.adia", "--", "sh", "check.sh"]);
    assert!(exit == 1 && out.contains("outside any sandbox"), "{out}");
    let own = env!("CARGO_BIN_EXE_adiabatic");
    let boxed = [
        "run-policy",
        "fixed.adia",
        "--allow-root",
        "--",
        "sh",
        "check.sh",
    ];
    let (exit, out) = p.adiabatic(
        &[
            &["observe", "fixed.adia", "--json", "o.json", "--", own][..],
            &boxed,
        ]
        .concat(),
    );
    assert!(exit == 0 && out.contains("CONFORMS"), "{out}");
    assert!(p.read("o.json").contains("\"verdict\":\"CONFORMS\""));

    // A file the agent can write, used but not declared.
    let narrow = fixed.replace("write     \"./src\"", "write \"./src\", \"./check.sh\"");
    p.file("narrow.adia", &narrow.replace("inert", "run_code"));
    let (exit, out) = p.adiabatic(&["observe", "narrow.adia", "--", "sh", "check.sh"]);
    assert!(
        exit == 1 && out.contains("./check.sh: not declared") && out.contains("fix:"),
        "{out}"
    );
}
