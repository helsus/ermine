//! Build, release and test tasks; the Justfile lists them.
// A lab case reads best from top to bottom, with names such as ip_a and ip_b.
#![allow(clippy::similar_names, clippy::too_many_lines)]

mod actions;
mod bench;
mod bench_report;
mod build;
mod dist;
mod e2e;
mod fuzz;
mod hardware;
mod headscale;
mod lab;
mod machine;
mod package;
mod profile;
mod release;
mod servers;
mod toolchains;
mod util;

use std::process::ExitCode;

use util::{Result, bail};

fn run(command: &str, args: &[String]) -> Result {
    match command {
        "build" => build::run(args),
        "toolchains" => toolchains::run(args),
        "package" => package::run(args),
        "smoke" => dist::smoke(args),
        "dist" => dist::dist(args),
        "bump" => release::bump(args),
        "changelog-check" => release::check(),
        "feed" => release::feed(args),
        "promote" => release::promote(args),
        "publish" => release::publish(args),
        "actions-lock" => actions::run(args),
        "fuzz" => fuzz::run(args),
        "e2e" => e2e::run(args),
        "lab" => hardware::run(args),
        "lab-cases" => machine::run(args),
        "bench-e2e" => bench::run(args),
        "profile" => profile::run(args),
        // Helpers the labs start in their namespaces.
        "serve" => servers::run(args),
        _ => bail!("unknown command '{command}'; `just --list` shows the tasks"),
    }
}

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    let command = args.next().unwrap_or_default();
    match run(&command, &args.collect::<Vec<_>>()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}
