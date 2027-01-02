//! `adiabatic doctor`: what works on this machine, and how to fix what does not.

use crate::model;
use std::fs;
use std::process::{Command, Stdio};

fn works(program: &str, args: &[&str]) -> Result<(), String> {
    let mut command = Command::new(program);
    command
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null());
    match command.output() {
        Err(_) => Err("not installed".into()),
        Ok(out) if out.status.success() => Ok(()),
        Ok(out) => {
            let text = String::from_utf8_lossy(&out.stderr);
            Err(text
                .lines()
                .next()
                .unwrap_or("it failed without a message")
                .to_string())
        }
    }
}

/// Prints one line per check. Returns 0 when `run` can work.
pub fn examine() -> u8 {
    let mut blocked = false;
    let mut line = |needed: bool, name: &str, result: Result<(), String>, fix: &str| match result {
        Ok(()) => println!("ok       {name}"),
        Err(why) => {
            blocked |= needed;
            println!(
                "{}  {name}: {why}",
                if needed { "MISSING" } else { "limited" }
            );
            println!("         {fix}");
        }
    };
    let linux = if cfg!(target_os = "linux") {
        Ok(())
    } else {
        Err("this is not Linux".into())
    };
    line(
        true,
        "Linux",
        linux,
        "use a Linux machine, container or virtual machine; `check` works elsewhere",
    );
    let sandbox = works(
        "bwrap",
        &[
            "--ro-bind",
            "/",
            "/",
            "--unshare-user",
            "--unshare-net",
            "--unshare-pid",
            "true",
        ],
    );
    let restricted = fs::read_to_string("/proc/sys/kernel/apparmor_restrict_unprivileged_userns")
        .is_ok_and(|v| v.trim() == "1");
    let fix = match &sandbox {
        Err(why) if why == "not installed" => "install it: sudo apt install bubblewrap (or dnf, pacman)",
        _ if restricted => {
            "Ubuntu restricts user namespaces: add an AppArmor profile for bwrap, or ask your administrator"
        }
        _ => "user namespaces look disabled: in a container, its security options decide",
    };
    line(
        true,
        "bwrap can build a sandbox (run, run-policy)",
        sandbox,
        fix,
    );
    line(
        true,
        "not root",
        model::refuse_root(false).map_err(|_| "you are root".into()),
        "use a normal account; --allow-root accepts that root's files stay readable inside",
    );
    let place = model::places().map(drop);
    line(
        true,
        "current directory",
        place,
        "cd into the project you want to protect",
    );
    line(
        false,
        "strace can trace (learn, observe)",
        works("strace", &["-f", "-qq", "-e", "trace=none", "true"]),
        "install it: sudo apt install strace (or dnf, pacman)",
    );
    if blocked {
        return 2;
    }
    println!("\nNext: adiabatic learn -- <the command that uses your code, e.g. make test>");
    0
}
