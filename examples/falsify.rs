//! Differential campaign: random mount sequences, the model against the kernel.
//! Usage: cargo run --release --example falsify -- [count] [seed]

use adiabatic::model::{Access, Model};
use std::{env, fs, process::Command};

const DIRS: [&str; 6] = ["", "/a", "/a/b", "/a/b/c", "/a/d", "/e"];

fn main() {
    let mut args = env::args().skip(1).filter_map(|a| a.parse::<u64>().ok());
    let (count, mut seed) = (args.next().unwrap_or(2000), args.next().unwrap_or(1));
    // xorshift: reproducible from the seed, no dependency.
    let mut random = move |n: usize| {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        (seed % n as u64) as usize
    };
    let temp = fs::canonicalize(env::temp_dir()).unwrap();
    let root = temp.join(format!("falsify-{}", std::process::id()));
    let dirs: Vec<String> = DIRS
        .iter()
        .map(|d| format!("{}{d}", root.display()))
        .collect();
    for dir in &dirs {
        fs::create_dir_all(dir).unwrap();
        fs::write(format!("{dir}/canary"), "host").unwrap();
    }
    let mut script = String::new();
    for (i, d) in dirs.iter().enumerate() {
        script += &[
            "grep -qs host ",
            d,
            "/canary && echo r",
            &i.to_string(),
            "; echo x >",
            d,
            "/w; ",
        ]
        .concat();
    }
    let (mut compared, mut disagreements, mut rejected, mut unsound) = (0, 0, 0, 0);
    let mut positives = 0;
    for _ in 0..count {
        let mut command: Vec<String> = ["bwrap", "--ro-bind", "/usr", "/usr"]
            .map(String::from)
            .to_vec();
        for link in ["/bin", "/lib", "/lib64"] {
            if let Ok(target) = fs::read_link(link) {
                command.extend([
                    "--symlink".into(),
                    target.display().to_string(),
                    link.into(),
                ]);
            }
        }
        for _ in 0..1 + random(5) {
            let dir = dirs[random(dirs.len())].clone();
            match ["--ro-bind", "--bind", "--tmpfs"][random(3)] {
                "--tmpfs" => command.extend(["--tmpfs".into(), dir]),
                flag => command.extend([flag.into(), dir.clone(), dir]),
            }
        }
        let parts: Vec<&str> = command.iter().map(String::as_str).collect();
        let model = Model::parse(&parts).expect("generated commands are in the fragment");
        let out = Command::new("bwrap")
            .args(&parts[1..])
            .args(["sh", "-c", &format!("{script}echo done")])
            .output()
            .unwrap();
        let seen = String::from_utf8_lossy(&out.stdout);
        if !seen.contains("done") {
            rejected += 1;
            continue;
        }
        for (i, dir) in dirs.iter().enumerate() {
            let access = model.access(dir.as_ref());
            let readable = seen.lines().any(|l| l == format!("r{i}"));
            let writable = fs::remove_file(format!("{dir}/w")).is_ok();
            compared += 2;
            positives += u32::from(writable);
            if readable != (access != Access::Hidden) || writable != (access == Access::ReadWrite) {
                disagreements += 1;
                unsound += u32::from(
                    (readable && access == Access::Hidden)
                        || (writable && access != Access::ReadWrite),
                );
                if env::var_os("SHOW").is_some() {
                    println!("COUNTEREXAMPLE {dir}: model {access:?}, read {readable}, write {writable}\n  {command:?}");
                }
            }
        }
    }
    fs::remove_dir_all(&root).unwrap();
    println!("{count} configurations, {compared} observations, {disagreements} disagreements, {rejected} rejected by bwrap, {unsound} in the unsafe direction, {positives} writes observed");
    // Positive control: a harness that never sees a write proves nothing.
    assert!(positives > 0, "the harness observed no write at all");
}
