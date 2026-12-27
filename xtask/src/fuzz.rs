//! Short coverage-guided runs of cargo-fuzz: `fuzz [TARGET...]`, `FUZZ_SECONDS` (60) per target.
use std::fs;
use std::path::{Path, PathBuf};
use std::thread;

use crate::util::{
    Result, Run as _, TempDir, bail, cargo, cmd, ensure, file_name, nightly, number, root, var,
};

fn files(dir: &Path, found: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(dir).into_iter().flatten().flatten() {
        let path = entry.path();
        if path.is_dir() {
            files(&path, found);
        } else {
            found.push(path);
        }
    }
}

pub(crate) fn run(requested: &[String]) -> Result {
    let seconds: u32 = number("FUZZ_SECONDS", 60)?;
    let toolchain = nightly()?;
    let dir = root().join("fuzz");
    let mut all = Vec::new();
    files(&dir.join("fuzz_targets"), &mut all);
    let mut targets: Vec<_> = all
        .iter()
        .map(|f| file_name(&f.with_extension("")))
        .collect();
    targets.sort();
    if !requested.is_empty() {
        if let Some(unknown) = requested.iter().find(|t| !targets.contains(t)) {
            bail!("unknown fuzz target: {unknown}");
        }
        targets = requested.to_vec();
    }
    // cargo-fuzz has no --locked: check the lockfile before and after.
    let manifest = dir.join("Cargo.toml");
    cargo()
        .args([&toolchain, "metadata", "--locked", "--format-version=1"])
        .arg("--manifest-path")
        .arg(manifest)
        .text()?;
    let lock = fs::read(dir.join("Cargo.lock"))?;

    // A prebuilt cargo-fuzz defaults to its own musl target, which ASan refuses.
    let host = format!("{}-unknown-linux-gnu", std::env::consts::ARCH);
    let fuzz = |action: &str| {
        let mut command = cargo();
        command.args([&toolchain, "fuzz", action]).args([
            "--sanitizer",
            "address",
            "--build-std",
            "--target",
            &host,
        ]);
        if !var("CARGO_TARGET_DIR").is_empty() {
            command.args(["--target-dir", &var("CARGO_TARGET_DIR")]);
        }
        command
    };
    // Build once, then fuzz all at once: each libFuzzer process uses one core.
    fuzz("build").run()?;
    let corpus = TempDir::new("fuzz")?;
    // ASan keeps every distinct allocation stack: with full stacks, recursive parsers reach
    // libFuzzer's memory limit within hours.
    let asan = format!("malloc_context_size=8:{}", var("ASAN_OPTIONS"));
    let mut runs = Vec::new();
    for target in &targets {
        let work = corpus.join(target);
        let seeds = dir.join("corpus").join(target);
        if seeds.exists() {
            cmd!("cp", "-r", &seeds, &work).run()?;
        } else {
            fs::create_dir(&work)?;
        }
        let mut command = fuzz("run");
        command
            .arg(target)
            .arg(work)
            .args(["--", "-timeout=10", "-print_final_stats=1"])
            .arg(format!("-max_total_time={seconds}"))
            .env("ASAN_OPTIONS", &asan);
        runs.push((target, command));
    }
    let failed = thread::scope(|scope| {
        let threads: Vec<_> = runs
            .iter_mut()
            .map(|(target, command)| scope.spawn(move || (target, command.output())))
            .collect();
        let mut failed = Vec::new();
        for thread in threads {
            let (target, out) =
                (thread.join()).map_err(|_| std::io::Error::other("a fuzz thread panicked"))?;
            let out = out?;
            for text in [&out.stdout, &out.stderr] {
                for line in String::from_utf8_lossy(text).lines() {
                    println!("[{target}] {line}");
                }
            }
            if !out.status.success() {
                failed.push((*target).clone());
            }
        }
        Ok::<_, std::io::Error>(failed)
    })?;
    ensure!(failed.is_empty(), "failed: {}", failed.join(" "));
    ensure!(
        fs::read(dir.join("Cargo.lock"))? == lock,
        "fuzz/Cargo.lock changed"
    );
    Ok(())
}
