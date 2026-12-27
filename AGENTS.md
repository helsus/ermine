# Working on Ermine

Commands and crates are in [docs/build.md](docs/build.md).

## Checks

- Every change must pass `just check`.
- Use `just test` instead of `cargo test`: some tests need their own process.
- When you update dependencies, also update `fuzz/Cargo.lock`.
- Give time limits in tests seconds of slack: CI machines are loaded.

## Design limits

- The main target is a Keenetic router: MIPS, two cores, Linux 4.9, little RAM. Add a fallback for newer kernel features. Measure speed on a router: gains on x86 often don't carry over.
- Router storage is flash. Keep runtime files in tmpfs, and write to flash only on a real change.
- The router's manager, ndm, owns its configuration, firewall, and port 53. Repair what it removes, and don't compete for what it owns.
- Control loops wait on events and back off between retries.
- In the packet path, use threads instead of tokio.
- Features that change the router or the tailnet are off by default.

## Rules

- For each fixed bug, add a test that fails without the fix.
- Each `unsafe` needs a local `#[allow]` and a `SAFETY` comment.
- Keep comments short, and say only what the code doesn't.
- Files are plain ASCII. In Markdown, put each paragraph on one line.
- Changelog entries say what changes for users in one or two sentences. They compare with the last stable release: for a bug that only a release candidate had, correct the entry of the feature instead of adding one.
- In workflows, reference actions by exact tag, and lock them in `.github/workflows/actions.lock` with `just actions-lock`. Use only pinned actions, `just` recipes, and `.github/release.sh` as steps. In jobs that attest, run only GitHub's actions and `.github/release.sh`.
