//! `actions-lock [ARGS]`: `gh actions-lock`, in the pinned version.
use crate::util::{Result, Run as _, bail, cmd, var, which};

const EXTENSION: &str = "github/gh-actions-lock";
// renovate: datasource=github-releases depName=github/gh-actions-lock
const VERSION: &str = "v0.5.1";

pub(crate) fn run(args: &[String]) -> Result {
    let verify = args.iter().any(|a| a == "--verify-local");
    if verify && !which("gh") && var("CI") != "true" {
        eprintln!("actions-lock: skipped, gh is not installed (CI runs it)");
        return Ok(());
    }
    let list = cmd!("gh", "extension", "list").text()?;
    let mut installed = list
        .lines()
        .map(|line| line.split('\t').collect::<Vec<_>>());
    match installed.find(|columns| columns.get(1) == Some(&EXTENSION)) {
        None => cmd!("gh", "extension", "install", EXTENSION, "--pin", VERSION).run()?,
        Some(columns) if columns.get(2) == Some(&VERSION) => {}
        Some(columns) => bail!(
            "gh-actions-lock is {:?}, want {VERSION}: gh extension remove gh-actions-lock",
            columns.get(2)
        ),
    }
    cmd!("gh", "actions-lock").args(args).run()
}
