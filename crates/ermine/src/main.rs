//! The `ermine` binary; the daemon is `ermine-app`. The packages are separate because
//! `[profile.release.package.ermine]` sets the opt-level of the fat LTO pipeline.

fn main() {
    ermine_app::main();
}
