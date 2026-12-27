# `just` lists the recipes, and CI runs the same ones. Anything longer than a few lines is in xtask/.

set shell := ["bash", "-euo", "pipefail", "-c"]
set script-interpreter := ["bash", "-euo", "pipefail"]

# renovate: datasource=rust-version depName=rust-nightly versioning=rust-release-channel
rust_nightly := "nightly-2026-12-21"
# For build-std, Miri, sanitizers and fuzzing.
export ERMINE_NIGHTLY := env("ERMINE_NIGHTLY", rust_nightly)

# Crates that behave the same on every processor: no C, data layouts or raw pointers.
portable := "ermine ermine-app ermine-keenetic ermine-localapi"
arch_tests := "--profile arch --workspace --exclude xtask " + prepend("--exclude ", portable)

# Tests of ermine-io that reach unsafe code and run in Miri.
miri_tests := "relay_queue:: pipeline::tests::shared_workers pipeline::tests::wake_and_wrap pipeline::tests::waiting_for pipeline::tests::a_dropped offload::tests::split_coalesce_roundtrip offload::tests::detach_makes"

[private]
default:
    @just --list --unsorted

# The main CI checks. They need no router, root or QEMU
check: deny fmt-check lint-all features test-all doc-check changelog-check harness-check lint-shell lint-actions actions-lock-check

fmt:
    cargo fmt --all

fmt-check:
    cargo fmt --all -- --check

# Clippy on the router build; --no-default-features for the server build
lint *flags="--features ermine/profiling":
    cargo clippy --locked --workspace --all-targets {{ flags }} -- -D warnings

lint-all: lint (lint "--no-default-features")

# Tests of the router build; ARGS go to nextest
test *args:
    cargo nextest run --locked --workspace --features ermine/network-fixture {{ args }}

# Tests of the server build, for the crates that differ from the router build
test-server *args:
    cargo nextest run --locked --workspace --no-default-features --features ermine/network-fixture \
        -E 'rdeps(ermine-keenetic) - package(ermine-keenetic) - binary(package_scripts) - test(/^pq_sim::/)' {{ args }}

# Tests of both builds, and the doc tests
test-all: test test-server doctest

# Tests that depend on the processor, without QEMU
test-arch *args: arch-check
    cargo nextest run --locked {{ arch_tests }} {{ args }}

# Fails, and shows the lines, if a crate in `portable` has code that depends on the processor
[private]
arch-check:
    grep -rnE 'target_(arch|endian|pointer_width|has_atomic)|ne_bytes|size_of|zeroed|asm!|repr\(C|\*(const|mut) |&raw ' \
        {{ prepend("crates/", append("/src", portable)) }} && exit 1 || [ $? = 1 ]

# Doc tests
doctest:
    cargo test --locked --workspace --doc

# Compile each library alone, with only its own features
[script]
features:
    for crate in $(ls crates | grep -vx ermine); do
        cargo check --quiet --locked --package "$crate" --lib
        cargo check --quiet --locked --package "$crate" --lib --no-default-features
    done

doc-check:
    RUSTDOCFLAGS="${RUSTDOCFLAGS:+$RUSTDOCFLAGS }-D warnings" cargo doc --locked --workspace --no-deps

# Check the dependency policy and the license texts
deny: && (crate-notices "target/crate-notices.md")
    cargo deny --locked check

# Write the licenses of the crates in the released binaries to FILE, as Markdown
[script]
crate-notices file:
    mkdir -p "$(dirname "{{ file }}")"
    cargo fetch --locked
    cargo about generate --manifest-path crates/ermine/Cargo.toml --config about.toml --frozen --fail \
        --output-file "{{ file }}" about.hbs
    # Without a license file, a crate gets a template without its copyright line.
    ! grep -n "<year>" "{{ file }}"

# Check the fuzz harness: format, build and dependency policy
harness-check:
    cargo fmt --manifest-path fuzz/Cargo.toml -- --check
    cargo check --locked --all-targets --manifest-path fuzz/Cargo.toml
    cargo deny --locked --manifest-path fuzz/Cargo.toml --config deny.toml check

# ShellCheck; the router scripts run in BusyBox
lint-shell:
    shellcheck .github/release.sh
    shellcheck --shell=busybox deploy/S99ermine deploy/hooks/*.sh deploy/opkg/postinst deploy/opkg/prerm \
        xtask/src/machine.sh

lint-actions:
    zizmor --offline --pedantic .github

# Update .github/workflows/actions.lock
actions-lock:
    cargo xtask actions-lock --no-interactive

actions-lock-check:
    cargo xtask actions-lock --verify-local

[private]
nightly:
    rustup toolchain list | grep "^$ERMINE_NIGHTLY-" >/dev/null || \
        rustup toolchain install "$ERMINE_NIGHTLY" --profile minimal --component rust-src

# Build a release binary: mipsel | aarch64 | x86_64
build arch *args: nightly
    cargo xtask build {{ arch }} {{ args }}

# Check a release binary: mipsel | aarch64 | x86_64
smoke arch:
    cargo xtask smoke {{ arch }}

# Make the Entware package of a built binary in target/package/: ARCH [BINARY]
package *args:
    cargo xtask package {{ args }}

# Processor-dependent tests for mipsel under QEMU
test-mipsel: (qemu-test "mipsel")

# Processor-dependent tests for aarch64 under QEMU
test-aarch64: (qemu-test "aarch64")

# Each test is a process that mostly starts the standard library, hence the optimized dependencies
[private]
qemu-test arch *args: nightly arch-check
    ERMINE_TEST_RUNNER="qemu-{{ arch }} -L /usr/{{ arch }}-linux-gnu" CARGO_UNSTABLE_BUILD_STD=std,panic_unwind \
        CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER=aarch64-linux-gnu-gcc \
        CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_RUNNER="qemu-aarch64 -L /usr/aarch64-linux-gnu" \
        cargo "+$ERMINE_NIGHTLY" nextest run --locked {{ arch_tests }} --target {{ arch }}-unknown-linux-gnu \
        --config 'profile.dev.package."*".opt-level=1' --config profile.dev.debug=0 {{ args }}

# Run the unsafe code of ermine-io in Miri
miri *args: nightly
    rustup component add miri --toolchain "$ERMINE_NIGHTLY"
    CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$PWD/target/miri}" cargo "+$ERMINE_NIGHTLY" miri nextest run \
        --locked --package ermine-io --test-threads num-cpus {{ args }} {{ miri_tests }}

# Tests under ASan, with UBSan for C; x86_64 only
[script]
sanitizers *args: nightly arch-check
    target=x86_64-unknown-linux-gnu
    export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$PWD/target/sanitizers}"
    export CC_x86_64_unknown_linux_gnu=clang CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER=clang
    # No -fsanitize for the link: Rust's ASan runtime also has the UBSan handlers.
    export CFLAGS_x86_64_unknown_linux_gnu="-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer"
    export RUSTFLAGS="-Zsanitizer=address -Cforce-frame-pointers=yes"
    export ASAN_OPTIONS="detect_stack_use_after_return=1:detect_leaks=1:halt_on_error=1"
    export UBSAN_OPTIONS="halt_on_error=1:print_stacktrace=1"
    CARGO_UNSTABLE_BUILD_STD=std cargo "+$ERMINE_NIGHTLY" nextest run --locked {{ arch_tests }} --target $target {{ args }}

# Fuzz TARGETs (default all), FUZZ_SECONDS (60) each
fuzz *targets: nightly
    cargo xtask fuzz {{ targets }}

# Network labs with a temporary Headscale: CASES or groups; an unknown name lists them
e2e *cases="all":
    cargo xtask e2e {{ cases }}

# Test machines from lab.env: [check [NAME...]] | ssh NAME [COMMAND...] | test NAME [CASE...]
[positional-arguments]
lab *args:
    cargo xtask lab "$@"

# Benchmark in network namespaces: [ermine] [tailscaled] [wireguard] | report FILE
bench-e2e *args:
    cargo xtask bench-e2e {{ args }}

# Read a profile of the daemon: symbolize BINARY DUMP [TOP]
profile +args:
    cargo xtask profile {{ args }}

# Set VERSION; a stable one gets the Unreleased notes
bump version:
    cargo xtask bump {{ version }}

# Check that CHANGELOG.md has notes for this version
changelog-check:
    cargo xtask changelog-check

# Build musl toolchains for ARCHES (default all) in ERMINE_MUSL_TOOLCHAINS (/opt/x-tools)
musl-toolchains *arches:
    cargo xtask toolchains {{ arches }}

# Ubuntu's AppArmor blocks the user namespaces of the labs and the helper tests
[private]
ci-userns:
    if [ -e /proc/sys/kernel/apparmor_restrict_unprivileged_userns ]; then sudo sysctl -qw kernel.apparmor_restrict_unprivileged_userns=0; fi

# QEMU for the smoke test of a release build
[private]
ci-qemu:
    sudo apt-get update -q
    sudo apt-get install -y -q --no-install-recommends qemu-user

# Cross compiler and QEMU for mipsel on Ubuntu 24.04; 26.04 has no such compiler
[private]
ci-cross-deps arch:
    sudo apt-get update -q
    sudo apt-get install -y -q --no-install-recommends \
        gcc-{{ arch }}-linux-gnu libc6-dev-{{ arch }}-cross qemu-user

# Release files of ARCH into target/dist/, with the program of CANDIDATE if set
[private]
ci-release-build arch: nightly
    ERMINE_AUDITABLE=1 cargo xtask dist {{ arch }} target/dist ${CANDIDATE:-}
    just smoke {{ arch }}

# Build this commit's router packages like release.yml, for `just publish` to compare
rebuild: nightly
    ERMINE_AUDITABLE=1 cargo xtask dist mipsel target/rebuilt
    ERMINE_AUDITABLE=1 cargo xtask dist aarch64 target/rebuilt

# Sign and publish the release that release.yml built from this commit
publish:
    cargo xtask publish

# The opkg feeds on GitHub Pages, from the published releases
[private]
ci-feed dir:
    cargo xtask feed "{{ dir }}"

# Print KEY=HASH  FILE for FILE in target/dist, for GITHUB_OUTPUT
[private]
ci-release-hash key file:
    @cd target/dist && echo "{{ key }}=$(sha256sum -- {{ file }})"

# Third-party notices of a release, into target/dist/
[private]
ci-release-notices: nightly (crate-notices "target/crate-notices.md")
    mkdir -p target/dist
    cat THIRD_PARTY_NOTICES.md target/crate-notices.md > target/dist/THIRD_PARTY_NOTICES.md
    # The standard library is from this toolchain.
    cp "$(rustc "+$ERMINE_NIGHTLY" --print sysroot)/share/doc/rust/COPYRIGHT-library.html" \
        target/dist/RUST_LIBRARY_NOTICES.html
