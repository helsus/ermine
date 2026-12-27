#!/usr/bin/env bash
# Decides on a release and attests it, for release.yml. Run it from the repository root.
# `just publish` signs and publishes the release, see docs/release.md.
#
# Uses only bash, coreutils, sed, awk, git and GitHub's actions: another tool could change a
# release.
# Any job can replace an artifact: files are checked against hashes from the outputs of the jobs
# that made them.
set -euo pipefail
shopt -s inherit_errexit 2> /dev/null || : # bash 3.2 of macOS lacks it

ROUTERS=(mipsel aarch64)
NOTICES=(THIRD_PARTY_NOTICES.md RUST_LIBRARY_NOTICES.html)
UNIT=ermine-server.service

die() {
    echo "error: $*" >&2
    exit 1
}

# The version that this commit releases.
version() {
    local version
    version=$(cat VERSION)
    [[ $version =~ ^[0-9]+\.[0-9]+\.[0-9]+(-rc\.[0-9]+)?$ ]] || die "VERSION: bad version '$version'"
    echo "$version"
}

# The built files of a release, in the order of BUILT.
built_files() {
    local arch
    for arch in "${ROUTERS[@]}"; do echo "ermine-keenetic-$arch.ipk"; done
    echo ermine-x86_64
}

# collect IN OUT: the release in OUT, from the artifacts in IN. BUILT and NOTICE_SUMS are `HASH 
# FILE` lines.
# OUT.built gets the lines that may be attested as built from this commit.
collect() {
    local in=$1 out=$2 version arch sums listed
    version=$(version)
    sums=$(sed '/^$/d' <<< "${BUILT:?}"$'\n'"${NOTICE_SUMS:?}")
    [ "$(cut -c67- <<< "$sums")" = "$(built_files; printf '%s\n' "${NOTICES[@]}")" ] ||
        die "BUILT and NOTICE_SUMS name other files than $version has"
    rm -rf "$out" "$out.built"
    mkdir -p "$out"
    for arch in "${ROUTERS[@]}"; do
        cp "$in/release-$arch/ermine-keenetic-$arch.ipk" "$out/"
    done
    cp "$in/release-x86_64/ermine-x86_64" "${NOTICES[@]/#/$in/notices/}" "$out/"
    (cd "$out" && sha256sum --strict --quiet -c <<< "$sums")
    cp "deploy/$UNIT" "$out/"
    listed=$(cd "$out" && sha256sum -- *)
    printf '# ermine %s\n%s\n' "$version" "$listed" > "$out/SHA256SUMS"
    # Not the notices: a crate of their job could pass any program off as one.
    { head -n 3 <<< "$sums"; (cd "$out" && sha256sum -- "$UNIT" SHA256SUMS); } > "$out.built"
    cat "$out/SHA256SUMS"
}

# section NAME: that section of the changelog.
section() {
    awk -v heading="## [$1]" '
        index($0, heading) == 1 { found = 1; next }
        found && (/^## / || /^\[[^]]+\]: /) { exit }
        found { print }' CHANGELOG.md | sed '/./,$!d'
}

# candidate: the tag of the last candidate of this version, if only the version and documentation
# changed since. The release then gets the programs of the candidate.
candidate() {
    local version tag changed
    version=$(version)
    tag=$(git tag --list "v$version-rc.*" --sort=-version:refname | sed -n 1p)
    [ -n "$tag" ] || return 0
    changed=$(git diff --name-only "refs/tags/$tag" -- . \
        ':!VERSION' ':!CHANGELOG.md' ':!README.md' ':!SECURITY.md' ':!docs')
    if [ -n "$changed" ]; then
        printf '%s\n' "$version needs \`just rebuild\` or another candidate, as these files changed since $tag:" "$changed" >&2
        return
    fi
    echo "$version gets the programs of $tag, without \`just rebuild\`" >&2
    echo "$tag"
}

# decide: prints `tag=vX` if this commit's version has no tag, else `tag=`, and `candidate=TAG`. A
# candidate's notes are under Unreleased.
decide() {
    local version tag notes=Unreleased below candidate
    version=$(version)
    tag=v$version
    if [ -n "$(git tag --list "$tag")" ]; then
        echo "$tag is released" >&2
        echo "tag="
        return
    fi
    if [[ $version != *-* ]]; then
        notes=$version
        [ -z "$(section Unreleased)" ] || die "CHANGELOG.md has Unreleased entries: move them to $version"
    fi
    # Else the page of this release would lack them.
    below=$(awk -F '[][]' -v own="$version" '/^## \[[0-9]/ && $2 != own { print $2; exit }' CHANGELOG.md)
    [ -z "$below" ] || [ -n "$(git tag --list "v$below")" ] ||
        die "$below was never released: discard this bump, revert the commit of that one, and bump again"
    [ -n "$(section "$notes")" ] || die "CHANGELOG.md has no notes under $notes"
    candidate=$(candidate)
    echo "tag=$tag"
    echo "candidate=$candidate"
}

command=${1:?command}
shift
case $command in
    decide | candidate | collect) "$command" "$@" ;;
    *) die "unknown command $command" ;;
esac
