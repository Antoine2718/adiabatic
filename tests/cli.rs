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

/// Builds a project with a sibling HOME and runs `prove-policy` on a written policy.
fn prove_policy(policy: &str) -> Output {
    let root = std::env::temp_dir().join(format!(
        "adiabatic-pol-{}-{:?}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let (project, home) = (root.join("project"), root.join("home"));
    std::fs::create_dir_all(project.join("src")).unwrap();
    std::fs::create_dir_all(&home).unwrap();
    let file = project.join("p.adia");
    std::fs::write(&file, policy).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_adiabatic"))
        .args(["prove-policy", file.to_str().unwrap()])
        .current_dir(&project)
        .env("HOME", &home)
        .output()
        .unwrap();
    let _ = std::fs::remove_dir_all(&root);
    out
}

#[test]
fn an_executing_reader_with_no_amplification_asserted_is_refuted() {
    let out = prove_policy(
        r#"policy "p" {
            filesystem { read_only "/usr", "/etc" cow_write "./src" }
            network none ipc none
            domains { domain agent { } domain ci { authority: run_code } }
            readers { reader tests in ci reads "./src" interprets executable }
            assert no_amplification(agent)
        }"#,
    );
    assert_eq!(
        out.status.code(),
        Some(1),
        "{}",
        String::from_utf8_lossy(&out.stdout)
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains("REFUTED"));
}

#[test]
fn an_unbounded_reader_is_never_a_global_proof() {
    let out = prove_policy(
        r#"policy "p" {
            filesystem { read_only "/usr", "/etc" cow_write "./src" }
            network none ipc none
            domains { domain agent { } domain human { authority: unbounded } }
            readers { reader review in human reads "./src" interprets inert }
        }"#,
    );
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stdout).contains("READER_UNBOUNDED"));
}

#[test]
fn an_inert_reader_closes() {
    let out = prove_policy(
        r#"policy "p" {
            filesystem { read_only "/usr", "/etc" cow_write "./src" }
            network none ipc none
            domains { domain agent { } domain viewer { authority: read_data } }
            readers { reader show in viewer reads "./src" interprets inert }
            assert no_amplification(agent)
        }"#,
    );
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stdout)
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains("READERS_CLOSED"));
}
