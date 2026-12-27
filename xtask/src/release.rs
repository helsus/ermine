//! `bump VERSION`: sets the version of the next release. `publish`: signs and publishes the release
//! that `release.yml` built from this commit, see docs/release.md. `promote`: a program of this
//! version, from its last candidate. `feed`: the opkg feeds. `changelog-check`: CHANGELOG.md has
//! the notes of this version.
use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::Command;

use ermine_crypto::release::{NAMESPACE, SIGNER, Sums, Version, field, package};
use ermine_crypto::sshsig::Signers;

use crate::package::{self, workspace_version};
use crate::util::{
    Result, Run as _, TempDir, bail, cmd, ensure, pause, read, root, sha256, var, var_or,
};

const ROUTERS: [&str; 2] = ["mipsel", "aarch64"];
pub(crate) const SERVER: &str = "ermine-x86_64";
const NOTICES: [&str; 2] = ["RUST_LIBRARY_NOTICES.html", "THIRD_PARTY_NOTICES.md"];
const OTHER_FILES: [&str; 4] = [NOTICES[0], NOTICES[1], "ermine-server.service", SERVER];

/// The trimmed body of the `## [NAME]` section, if there is one.
fn section(changelog: &str, name: &str) -> Option<String> {
    let heading = format!("## [{name}]");
    let mut lines = changelog.lines().skip_while(|l| !l.starts_with(&heading));
    lines.next()?;
    let body: Vec<_> = lines
        .take_while(|l| !l.starts_with("## ") && !crate::util::matches(r"^\[[^\]]+\]: ", l))
        .collect();
    Some(body.join("\n").trim().to_owned())
}

/// The changes since the last stable release. They stay under Unreleased until the next one.
fn notes(root: &Path, version: Version) -> Result<String> {
    let version = version.to_string();
    let name = if version.contains('-') {
        "Unreleased"
    } else {
        &version
    };
    let body = section(&read(root.join("CHANGELOG.md")), name)
        .ok_or_else(|| format!("CHANGELOG.md has no section {name}"))?;
    ensure!(
        !body.is_empty(),
        "CHANGELOG.md: the section {name} is empty"
    );
    Ok(body)
}

/// The changelog with the Unreleased notes under the stable VERSION, unless that has a section.
fn release_notes(changelog: &str, version: Version, date: &str) -> Result<String> {
    if section(changelog, &version.to_string()).is_some() {
        return Ok(changelog.to_owned());
    }
    let link = r"(?m)^\[Unreleased\]: (\S+)/(?:compare/(v\S+)\.\.\.main|commits/main)$";
    let old = crate::util::group(link, changelog, 0).ok_or("CHANGELOG.md: no Unreleased link")?;
    let github = crate::util::group(link, changelog, 1).unwrap_or_default();
    let changes = match crate::util::group(link, changelog, 2) {
        Some(last) => format!("compare/{last}...v{version}"),
        None => format!("releases/tag/v{version}"),
    };
    let heading = "## [Unreleased]\n";
    Ok(changelog
        .replacen(heading, &format!("{heading}\n## [{version}] - {date}\n"), 1)
        .replacen(
            &old,
            &format!(
                "[Unreleased]: {github}/compare/v{version}...main\n[{version}]: {github}/{changes}"
            ),
            1,
        ))
}

/// Sets VERSION in DIR, and moves the notes of a stable one.
fn set_version(dir: &Path, version: Version) -> Result {
    fs::write(dir.join("VERSION"), format!("{version}\n"))?;
    if version.is_stable() {
        let path = dir.join("CHANGELOG.md");
        let date = cmd!("date", "+%F").text()?;
        fs::write(&path, release_notes(&read(&path), version, date.trim())?)?;
    }
    // Fails for missing or misplaced notes.
    let decision = cmd!("bash", root().join(".github/release.sh"), "decide")
        .current_dir(dir)
        .stderr(std::process::Stdio::inherit())
        .text()?;
    ensure!(
        decision.starts_with("tag=v"),
        "choose a version without a release"
    );
    Ok(())
}

/// `set_version`, which changes nothing if it fails.
fn try_version(dir: &Path, version: Version) -> Result {
    let files = ["VERSION", "CHANGELOG.md"].map(|name| dir.join(name));
    let old = [fs::read(&files[0])?, fs::read(&files[1])?];
    let result = set_version(dir, version);
    if result.is_err() {
        for (file, data) in files.iter().zip(old) {
            fs::write(file, data)?;
        }
    }
    result
}

pub(crate) fn bump(args: &[String]) -> Result {
    let [version] = args else {
        bail!("usage: bump X.Y.Z|X.Y.Z-rc.N");
    };
    let version = version.parse()?;
    fetch_tags()?;
    try_version(root(), version)?;
    cmd!("git", "-C", root(), "diff", "--stat").run()
}

fn fetch_tags() -> Result {
    let github = format!("https://github.com/{}", repo());
    // Unlike `--tags`, this also takes an empty repository.
    cmd!(
        "git",
        "-C",
        root(),
        "fetch",
        github,
        "refs/tags/*:refs/tags/*"
    )
    .run()
}

pub(crate) fn check() -> Result {
    notes(root(), workspace_version()?.parse()?).map(drop)
}

/// BINARY of version FROM with version TO in it.
pub(crate) fn stamp(mut binary: Vec<u8>, from: Version, to: Version) -> Result<Vec<u8>> {
    let old = field(&from.to_string());
    // Any other copy would keep the old version.
    let text = format!("ermine {from}");
    let found: Vec<_> = (0..binary.len())
        .filter(|&i| binary[i..].starts_with(text.as_bytes()))
        .collect();
    let [at] = found[..] else {
        bail!("{from} is {} times in its binary", found.len());
    };
    ensure!(
        binary[at..].starts_with(&old),
        "{from} can't be replaced in its binary"
    );
    binary[at..at + old.len()].copy_from_slice(&field(&to.to_string()));
    Ok(binary)
}

/// Downloads file NAME of the signed release FROM to DIR, and checks it with KEYS.
fn signed(mut gh: Command, keys: &str, from: Version, name: &str, dir: &Path) -> Result<Vec<u8>> {
    gh.args(["release", "download", &format!("v{from}")])
        .args(["-p", "SHA256SUMS*", "-p", name, "-D"])
        .arg(dir)
        .run()?;
    let get = |name: &str| fs::read(dir.join(name)).map_err(|e| format!("v{from}: {name}: {e}"));
    let data = get("SHA256SUMS")?;
    Signers::parse(keys, SIGNER, NAMESPACE)?.verify(&data, &get("SHA256SUMS.sig")?)?;
    let sums = Sums::parse(&data)?;
    ensure!(
        sums.version == from,
        "v{from} has the files of {}",
        sums.version
    );
    let file = get(name)?;
    sums.check(name, &file)?;
    Ok(file)
}

/// Downloads the program for ARCH of the signed release FROM to DIR. Returns it with version TO.
fn promoted(
    gh: Command,
    root: &Path,
    arch: &str,
    from: Version,
    to: Version,
    dir: &Path,
) -> Result<Vec<u8>> {
    let router = ROUTERS.contains(&arch);
    let name = if router { package(arch) } else { SERVER.into() };
    let keys = read(root.join("keys/allowed_signers"));
    let mut program = signed(gh, &keys, from, &name, dir)?;
    if router {
        program = unpack(&dir.join(name), dir)?;
    }
    stamp(program, from, to)
}

/// The program in PACKAGE, unpacked to DIR.
fn unpack(package: &Path, dir: &Path) -> Result<Vec<u8>> {
    for (archive, member) in [
        (package, "./data.tar.gz"),
        (&dir.join("data.tar.gz"), "./opt/sbin/ermine"),
    ] {
        cmd!("tar", "-C", dir, "-xf", archive, member).run()?;
    }
    Ok(fs::read(dir.join("opt/sbin/ermine"))?)
}

/// The program of each router package in DIR, with its name in SHA256SUMS: the release has no such
/// file.
fn programs(dir: &Path) -> Result<Vec<(String, Vec<u8>)>> {
    let program = |arch| {
        let tmp = TempDir::new("program")?;
        let program = unpack(&dir.join(package(arch)), tmp.path())?;
        Ok((format!("ermine-keenetic-{arch}"), program))
    };
    ROUTERS.into_iter().map(program).collect()
}

/// SHA256SUMS in DIR has the program of each router package.
fn check_programs(dir: &Path) -> Result {
    let sums = Sums::parse(&fs::read(dir.join("SHA256SUMS"))?)?;
    for (name, program) in programs(dir)? {
        sums.check(&name, &program)?;
    }
    Ok(())
}

/// The releases below this one.
#[derive(Clone, Copy)]
struct Below {
    stable: Option<Version>,
    /// The last candidate of this version.
    candidate: Option<Version>,
}

fn page(repo: &str, version: Version, below: Below, notes: &str) -> String {
    let github = format!("https://github.com/{repo}");
    let docs = format!("{github}/blob/v{version}");
    let mut page = Vec::new();
    if !version.is_stable() {
        page.push(format!(
            "This release candidate is for testing. If you find a bug, [open an issue]({github}/issues/new/choose)."
        ));
    }
    page.push(notes.to_owned());
    let links: Vec<_> = [below.stable, below.candidate]
        .into_iter()
        .flatten()
        .map(|v| format!("[since v{v}]({github}/compare/v{v}...v{version})"))
        .collect();
    if !links.is_empty() {
        let (channel, feed, section) = if version.is_stable() {
            ("", "opkg feed", "update-ermine")
        } else {
            (" --channel testing", "testing feed", "choose-a-channel")
        };
        page.push(format!(
            "All commits: {}.

## Update

- On a Keenetic router, run `opkg update` and `opkg upgrade ermine` with the [{feed}]({docs}/docs/keenetic.md#{section}), or run `ermine upgrade{channel}`.
- On a Linux server, follow the [update steps]({docs}/docs/servers.md#update-ermine).",
            links.join(", ")
        ));
    }
    page.push(format!(
        "## Install

Follow the guide for [Keenetic routers]({docs}/docs/keenetic.md#before-you-begin) or [Linux servers]({docs}/docs/servers.md#before-you-begin). To check the files and their [signature]({github}/releases/download/v{version}/SHA256SUMS.sig), see [Verify a release]({docs}/SECURITY.md#verify-a-release)."
    ));
    page.join("\n\n")
}

/// The keys of an `allowed_signers` file, as `ssh-add -L` prints them.
fn public_keys(text: &str) -> Result<Vec<String>> {
    Signers::parse(text, SIGNER, NAMESPACE)?;
    let key = |line: &str| {
        line.split(' ')
            .skip(2)
            .take(2)
            .collect::<Vec<_>>()
            .join(" ")
    };
    Ok(text.lines().map(key).collect())
}

struct Publish<'a> {
    /// Has CHANGELOG.md, keys/ and the packages of `just rebuild`.
    root: &'a Path,
    gh: &'a Path,
    /// The socket of the SSH agent.
    agent: &'a str,
    repo: &'a str,
    commit: &'a str,
    version: Version,
    /// The candidate whose programs this release gets, by `release.sh candidate`.
    candidate: Option<Version>,
    /// Asks for the version to publish.
    confirm: &'a dyn Fn() -> Result<String>,
}

impl Publish<'_> {
    fn gh(&self, args: &[&str]) -> Command {
        let mut command = cmd!(self.gh);
        command.args(args).env("GH_REPO", self.repo);
        command
    }

    fn api(&self, path: &str, args: &[&str]) -> Result<String> {
        let path = format!("repos/{}/{path}", self.repo);
        Ok(self
            .gh(&["api", &path])
            .args(args)
            .text()?
            .trim()
            .to_owned())
    }

    fn tag(&self) -> String {
        format!("v{}", self.version)
    }

    /// release.yml made FILE from COMMIT on main.
    fn attested(&self, file: &Path, commit: &str) -> Result {
        let workflow = format!("{}/.github/workflows/release.yml", self.repo);
        self.gh(&["attestation", "verify"])
            .arg(file)
            .args(["--repo", self.repo, "--signer-workflow", &workflow])
            .args(["--source-ref", "refs/heads/main"])
            .args(["--source-digest", commit, "--deny-self-hosted-runners"])
            .run()
    }

    /// The packages and the server binary in DIR have the programs of release FROM, which is of the
    /// commit of its tag.
    fn check_promoted(&self, from: Version, dir: &Path) -> Result {
        let tmp = TempDir::new("promoted")?;
        for arch in [ROUTERS[0], ROUTERS[1], "x86_64"] {
            let mut file = tmp.join(SERVER);
            let signed = tmp.join(arch);
            let program = promoted(self.gh(&[]), self.root, arch, from, self.version, &signed)?;
            fs::write(&file, program)?;
            if ROUTERS.contains(&arch) {
                let version = self.version.to_string();
                file = package::package(
                    arch,
                    &version,
                    Some(&file.display().to_string()),
                    tmp.path(),
                )?;
            }
            let name = crate::util::file_name(&file);
            ensure!(
                fs::read(&file)? == fs::read(dir.join(&name))?,
                "{name}: not the program of v{from}"
            );
            println!("{name}: the same as in v{from}, except for the version");
        }
        // `candidate` compared this commit with the tag, which nobody signed.
        let tag = format!("refs/tags/v{from}^{{commit}}");
        let commit = cmd!("git", "-C", self.root, "rev-parse", "--verify", tag).text()?;
        self.attested(&tmp.join("x86_64").join(SERVER), commit.trim())
    }

    /// Downloads the release to DIR. The attestation of SHA256SUMS proves that release.yml made it
    /// from this commit on main. Its programs are those of the candidate, or this machine built the
    /// same packages.
    fn download(&self, dir: &Path) -> Result<Vec<String>> {
        let run = self
            .gh(&["run", "list", "--workflow", "release.yml"])
            .args(["--status", "success", "--commit", self.commit])
            .args(["--json", "databaseId", "--jq", ".[0].databaseId // empty"])
            .text()?;
        let run = run.trim();
        ensure!(!run.is_empty(), "{}: no finished Release run", self.commit);
        self.gh(&["run", "download", run, "-n", "release", "-D"])
            .arg(dir)
            .run()?;
        let sums = dir.join("SHA256SUMS");
        self.attested(&sums, self.commit)?;
        let sums = Sums::parse(&fs::read(sums)?)?;
        let packages = ROUTERS.map(package);
        let mut names: Vec<_> = (OTHER_FILES.map(String::from).into_iter())
            .chain(packages.clone())
            .collect();
        names.sort();
        let mut listed: Vec<_> = sums.names().collect();
        listed.sort_unstable();
        ensure!(
            sums.version == self.version && listed == names,
            "SHA256SUMS is of ermine {}, with {listed:?}",
            sums.version
        );
        for name in &names {
            let data = fs::read(dir.join(name)).map_err(|e| format!("{name}: {e}"))?;
            sums.check(name, &data)?;
            if packages.contains(name) && self.candidate.is_none() {
                let own = fs::read(self.root.join("target/rebuilt").join(name))
                    .map_err(|e| format!("{name}: {e}: run `just rebuild`"))?;
                ensure!(
                    own == data,
                    "{name}: `just rebuild` made another package than GitHub from {}",
                    self.commit
                );
                println!("{name}: the same as built here");
            }
        }
        if let Some(from) = self.candidate {
            self.check_promoted(from, dir)?;
        }
        names.push("SHA256SUMS".into());
        Ok(names)
    }

    /// The releases that routers have or get next, with their keys: the newest one, and the newest
    /// that each channel offers.
    fn last(&self, releases: &[(Version, bool)]) -> Result<Vec<(Version, Vec<String>)>> {
        let newest = |wanted: &dyn Fn(Version, bool) -> bool| {
            let releases = releases.iter().filter(|(v, offered)| wanted(*v, *offered));
            releases.map(|(version, _)| *version).max()
        };
        let mut versions = vec![
            newest(&|_, _| true),
            newest(&|_, offered| offered),
            newest(&|version, offered| offered && version.is_stable()),
        ];
        versions.dedup();
        let mut last = Vec::new();
        for version in versions.into_iter().flatten() {
            let keys = keys_of(self.gh(&[]), self.repo, version)?;
            last.push((version, public_keys(&keys)?));
        }
        Ok(last)
    }

    /// The first of KEYS that the SSH agent has and that every last release accepts.
    fn signing_key(&self, keys: &[String], last: &[(Version, Vec<String>)]) -> Result<String> {
        let agent = cmd!("ssh-add", "-L")
            .env("SSH_AUTH_SOCK", self.agent)
            .text()?;
        let accepted = |key: &&String| last.iter().all(|(_, keys)| keys.contains(*key));
        let has = |key: &&String| agent.lines().any(|l| l.starts_with(&***key));
        let key = keys.iter().filter(accepted).find(has).ok_or_else(|| {
            let last: Vec<_> = last.iter().map(|(v, _)| format!(" and v{v}")).collect();
            format!(
                "the SSH agent has no key that this version{} accept, see docs/release.md, Signing keys",
                last.concat()
            )
        })?;
        Ok(key.clone())
    }

    /// Adds the date and the router programs to SHA256SUMS of RELEASE, and signs it.
    fn sign(&self, key: &str, dir: &Path, release: &Path) -> Result {
        let file = &release.join("SHA256SUMS");
        let date = cmd!("date", "-u", "+%F").text()?;
        let date = date.trim();
        let mut data = read(file).replacen('\n', &format!(" signed {date}\n"), 1);
        for (name, program) in programs(release)? {
            data.extend([&*sha256(&program), "  ", &*name, "\n"]);
        }
        ensure!(
            Sums::parse(data.as_bytes())?.signed.as_deref() == Some(date),
            "SHA256SUMS: no date"
        );
        fs::write(file, &data)?;
        check_programs(release)?;
        let public = dir.join("key.pub");
        fs::write(&public, format!("{key}\n"))?;
        println!(
            "Approve the signature in the SSH agent, SHA-256 {}",
            sha256(data.as_bytes())
        );
        cmd!(
            "ssh-keygen",
            "-Y",
            "sign",
            "-n",
            NAMESPACE,
            "-f",
            public,
            file
        )
        .env("SSH_AUTH_SOCK", self.agent)
        .run()?;
        let own = read(self.root.join("keys/allowed_signers"));
        let signature = fs::read(file.with_added_extension("sig"))?;
        Ok(Signers::parse(&own, SIGNER, NAMESPACE)?.verify(data.as_bytes(), &signature)?)
    }

    /// Release ID has the files NAMES of DIR.
    fn check_assets(&self, id: &str, dir: &Path, names: &[String]) -> Result {
        let line = r#".assets[] | (.digest | ltrimstr("sha256:")) + "  " + .name"#;
        let assets = self.api(&format!("releases/{id}"), &["--jq", line])?;
        let mut assets: Vec<_> = assets.lines().map(str::to_owned).collect();
        let mut local = Vec::new();
        for name in names {
            local.push(format!("{}  {name}", sha256(&fs::read(dir.join(name))?)));
        }
        assets.sort();
        local.sort();
        ensure!(
            assets == local,
            "{}: the release has other files",
            self.tag()
        );
        Ok(())
    }

    /// Creates the release as a draft, as publishing locks it, and returns its id.
    fn draft(&self, dir: &Path, names: &[String], page: &str) -> Result<String> {
        let tag = self.tag();
        let query = format!(".[] | select(.draft and .tag_name == \"{tag}\") | .id");
        let drafts = || self.api("releases", &["--paginate", "--jq", &query]);
        // Of an earlier attempt.
        for id in drafts()?.lines() {
            self.api(&format!("releases/{id}"), &["-X", "DELETE"])?;
        }
        let title = self.version.to_string();
        self.gh(&["release", "create", &tag, "--draft", "--title", &title])
            .args(["--target", self.commit, "--notes", page])
            .arg(format!("--prerelease={}", tag.contains('-')))
            .args(names.iter().map(|name| dir.join(name)))
            .run()?;
        let mut ids = drafts()?;
        for _ in 0..3 {
            if !ids.is_empty() {
                break;
            }
            pause(5.0);
            ids = drafts()?;
        }
        ensure!(ids.lines().count() == 1, "{tag}: drafts '{ids}'");
        self.check_assets(&ids, dir, names)?;
        Ok(ids)
    }

    fn run(&self) -> Result {
        let tag = self.tag();
        let notes = notes(self.root, self.version)?;
        let tags = self.api(
            &format!("git/matching-refs/tags/{tag}"),
            &["--jq", ".[].ref"],
        )?;
        let taken = tags.lines().any(|t| t == format!("refs/tags/{tag}"));
        ensure!(!taken, "{tag} is released");
        let keys = public_keys(&read(self.root.join("keys/allowed_signers")))?;
        ensure!(
            keys.len() > 1,
            "keys/allowed_signers: want a key and a spare"
        );
        let releases = releases(self.gh(&[]))?;
        let last = self.last(&releases)?;
        let key = self.signing_key(&keys, &last)?;

        let tmp = TempDir::new("publish")?;
        let dir = &tmp.join("release");
        fs::create_dir(dir)?;
        let mut names = self.download(dir)?;
        println!(
            "\n{tag} of {} from {}:\n\n{notes}\n",
            self.repo, self.commit
        );
        let mut answer = self.version.to_string();
        // A foreign spare would pass every other check, and routers would then trust it.
        if last.first().is_none_or(|(_, last)| *last != keys) {
            let before = last.first().map_or_else(
                || "There is no earlier release".to_owned(),
                |(version, _)| format!("v{version} has OTHER KEYS"),
            );
            println!("{before}: check that all of keys/allowed_signers are yours.\n");
            answer += " with new keys";
        }
        println!("This can't be undone. Type '{answer}' to sign and publish it:");
        ensure!((self.confirm)()? == answer, "not published");
        self.sign(&key, tmp.path(), dir)?;
        names.push("SHA256SUMS.sig".into());

        let below = || {
            releases
                .iter()
                .map(|(v, _)| *v)
                .filter(|v| *v < self.version)
        };
        let below = Below {
            stable: below().filter(|v| v.is_stable()).max(),
            candidate: below()
                .max()
                .filter(|v| v.stable() == self.version.stable()),
        };
        let page = page(self.repo, self.version, below, &notes);
        let id = self.draft(dir, &names, &page)?;
        let latest = if self.version.is_stable() {
            // The highest version: a patch of an older line doesn't take it.
            "legacy"
        } else {
            "false"
        };
        let latest = format!("make_latest={latest}");
        let commit = format!("target_commitish={}", self.commit);
        self.api(
            &format!("releases/{id}"),
            &[
                "-X",
                "PATCH",
                "--silent",
                "-F",
                "draft=false",
                "-f",
                &latest,
                "-f",
                &commit,
            ],
        )?;
        // Now nothing can change them.
        self.check_assets(&id, dir, &names)
            .map_err(|e| format!("{e}: DELETE IT"))?;
        let at = self.api(&format!("commits/refs/tags/{tag}"), &["--jq", ".sha"])?;
        ensure!(
            at == self.commit,
            "{tag} is at {at}, not {}: DELETE IT",
            self.commit
        );
        // GitHub signs an immutable release a little later.
        for wait in [5.0, 10.0, 20.0, 40.0] {
            if self.gh(&["release", "verify", &tag]).ok() {
                println!("{tag} is published");
                return Ok(());
            }
            pause(wait);
        }
        bail!(
            "{tag} is published, but `gh release verify {tag}` fails: is release immutability on? \
             Then run the Feed workflow"
        )
    }
}

/// The published versions, and whether `ermine upgrade` offers them.
fn releases(mut gh: Command) -> Result<Vec<(Version, bool)>> {
    let line = r#".[] | "\(.tagName) \(.isPrerelease)""#;
    let list = gh
        .args(["release", "list", "--exclude-drafts", "--limit", "1000"])
        .args(["--json", "tagName,isPrerelease", "--jq", line])
        .text()?;
    Ok(list
        .lines()
        .filter_map(|line| {
            let (tag, prerelease) = line.split_once(' ')?;
            let version: Version = tag.strip_prefix('v')?.parse().ok()?;
            // `ermine upgrade` offers no withdrawn release.
            Some((version, !version.is_stable() || prerelease == "false"))
        })
        .collect())
}

/// The `allowed_signers` file of a release.
fn keys_of(mut gh: Command, repo: &str, version: Version) -> Result<String> {
    // A branch can have the name of a tag.
    let file = format!("contents/keys/allowed_signers?ref=refs/tags/v{version}");
    gh.args(["api", &format!("repos/{repo}/{file}")])
        .args(["-H", "Accept: application/vnd.github.raw+json"])
        .text()
}

/// The opkg feeds in OUT: ARCH has the newest stable release, and testing/ARCH the newest of any
/// kind, as the channels of `ermine upgrade`. KEYS are those of `main`:
/// a tag can have any.
fn feeds(gh: &dyn Fn() -> Command, keys: &str, out: &Path) -> Result {
    let releases = releases(gh())?;
    // A withdrawn release takes its candidates with it.
    let offered = |v: &Version| !releases.contains(&(v.stable(), false));
    for (channel, testing) in [("", false), ("testing", true)] {
        let versions = releases.iter().map(|(version, _)| *version);
        let Some(version) = versions
            .filter(|v| offered(v) && (testing || v.is_stable()))
            .max()
        else {
            println!(
                "no release for {}",
                if testing { channel } else { "stable" }
            );
            continue;
        };
        for arch in ROUTERS {
            let tmp = TempDir::new("feed")?;
            let name = package(arch);
            let data = signed(gh(), keys, version, &name, tmp.path())?;
            for (archive, member) in [
                (&*name, "./control.tar.gz"),
                ("control.tar.gz", "./control"),
            ] {
                cmd!("tar", "-C", tmp.path(), "-xf", tmp.join(archive), member).run()?;
            }
            let control = read(tmp.join("control"));
            // The version is in the name, as Pages can serve an old index for some minutes.
            let name = format!("ermine-{version}-{arch}.ipk");
            let feed = out.join(channel).join(arch);
            fs::create_dir_all(&feed)?;
            fs::write(feed.join(&name), &data)?;
            let index = format!(
                "{}\nFilename: {name}\nSize: {}\nSHA256sum: {}\n\n",
                control.trim(),
                data.len(),
                sha256(&data)
            );
            fs::write(feed.join("Packages"), index)?;
            cmd!("gzip", "-9nf", feed.join("Packages")).run()?;
            println!("{}: ermine {version}", feed.display());
        }
        for name in NOTICES {
            let tmp = TempDir::new("feed")?;
            let data = signed(gh(), keys, version, name, tmp.path())?;
            fs::write(out.join(channel).join(name), data)?;
        }
    }
    ensure!(out.exists(), "no release for the feeds");
    Ok(())
}

pub(crate) fn feed(args: &[String]) -> Result {
    let [out] = args else {
        bail!("usage: feed DIR");
    };
    let repo = repo();
    let gh = || {
        let mut gh = cmd!("gh");
        gh.env("GH_REPO", &repo);
        gh
    };
    let keys = read(root().join("keys/allowed_signers"));
    feeds(&gh, &keys, Path::new(out))
}

fn tagged(tag: &str) -> Result<Option<Version>> {
    let version = tag.trim().strip_prefix('v').map(str::parse);
    Ok(version.transpose()?)
}

fn repo() -> String {
    var_or("GH_REPO", "helsus/ermine")
}

/// `promote ARCH TAG`: the program of release TAG, with this version, where `just build ARCH` puts
/// its own.
pub(crate) fn promote(args: &[String]) -> Result {
    let [arch, tag] = args else {
        bail!("usage: promote ARCH TAG");
    };
    let from = tagged(tag)?.ok_or("TAG is vX.Y.Z-rc.N")?;
    let mut gh = cmd!("gh");
    gh.env("GH_REPO", repo());
    let to = workspace_version()?.parse()?;
    let signed = TempDir::new("promote")?;
    let program = promoted(gh, root(), arch, from, to, signed.path())?;
    let file = crate::dist::binary(arch);
    if let Some(dir) = file.parent() {
        fs::create_dir_all(dir)?;
    }
    // Cargo has a hard link to it, and would take this program for its own.
    let _ = fs::remove_file(&file);
    fs::write(&file, program)?;
    Ok(fs::set_permissions(
        file,
        fs::Permissions::from_mode(0o755),
    )?)
}

pub(crate) fn publish(args: &[String]) -> Result {
    ensure!(args.is_empty(), "usage: publish");
    fetch_tags()?;
    let git = |args: &[&str]| cmd!("git", "-C", root()).args(args).text();
    let changed = git(&["status", "--porcelain", "--untracked-files=no"])?;
    ensure!(changed.is_empty(), "the checkout has changes:\n{changed}");
    let candidate = cmd!("bash", ".github/release.sh", "candidate")
        .current_dir(root())
        .text()?;
    Publish {
        root: root(),
        gh: &PathBuf::from("gh"),
        agent: &var("SSH_AUTH_SOCK"),
        repo: &repo(),
        commit: git(&["rev-parse", "HEAD"])?.trim(),
        version: workspace_version()?.parse()?,
        candidate: tagged(&candidate)?,
        confirm: &|| {
            let mut line = String::new();
            std::io::stdin().read_line(&mut line)?;
            Ok(line.trim().to_owned())
        },
    }
    .run()?;
    cmd!(
        "gh",
        "workflow",
        "run",
        "feed.yml",
        "--ref",
        "main",
        "-R",
        repo()
    )
    .run()
}

/// `.github/release.sh` and `Publish` in a small repository, with a stand-in for GitHub and a real
/// SSH agent.
#[cfg(test)]
mod tests {
    use super::*;
    use crate::package::tests::elf;

    const COMMIT: &str = "0123";
    /// Files in ../gh: `release/`, `draft` while it is one, `published`, `list` of the releases,
    /// `keys-VERSION`, `forged`, `swapped`, and `built-from`, the commit of `candidate/`.
    const GH: &str = r#"#!/bin/sh
gh=$(dirname "$0")/../gh
echo "$*" >> "$gh/log"
case "$*" in
    'run list '*' --commit 0123 '*) echo 5 ;;
    'run download 5 -n release -D '*) cp "$gh/../dist/"* "$7/" ;;
    'attestation verify '*'/x86_64/ermine-x86_64 '*' --source-ref refs/heads/main '*)
        case "$*" in *" --source-digest $(cat "$gh/built-from") "*) ;; *) exit 1 ;; esac ;;
    'attestation verify '*' --source-ref refs/heads/main --source-digest 0123 '*) [ ! -f "$gh/forged" ] ;;
    'api repos/a/b/git/matching-refs/tags/v'*) [ ! -f "$gh/published" ] || echo "refs/tags/v$V" ;;
    'api repos/a/b/commits/refs/tags/v'*) echo 0123 ;;
    'api repos/a/b/releases --paginate '*) [ ! -f "$gh/draft" ] || echo 7 ;;
    'api repos/a/b/releases/7 -X DELETE') rm -r "$gh/draft" "$gh/release" ;;
    'api repos/a/b/releases/7 -X PATCH '*)
        [ ! -f "$gh/swapped" ] || echo evil > "$gh/release/ermine-x86_64"
        mv "$gh/draft" "$gh/published" ;;
    'api repos/a/b/releases/7 --jq '*) cd "$gh/release" && sha256sum -- * ;;
    'release create v'*' --draft '*)
        mkdir "$gh/release"; : > "$gh/draft"
        for file in "$@"; do case "$file" in /*) cp "$file" "$gh/release/" ;; esac; done ;;
    'api repos/a/b/contents/keys/allowed_signers?ref=refs/tags/v'*) v=${2##*/v}; cat "$gh/keys-$v" ;;
    'release list --exclude-drafts --limit 1000 '*) cat "$gh/list" ;;
    'release download v1.0.0-rc.10 -p SHA256SUMS* -p '*' -D '*) mkdir -p "$9" && cp "$gh/candidate/"* "$9/" ;;
    'release verify '*) ;;
    *) echo "gh $*: unexpected" >&2; exit 1 ;;
esac
"#;
    struct Agent {
        dir: TempDir,
        process: std::process::Child,
    }

    impl Agent {
        fn new() -> Result<Self> {
            let dir = TempDir::new("agent")?;
            let socket = dir.join("s");
            let process = cmd!("ssh-agent", "-D", "-a", &socket)
                .stdout(std::process::Stdio::null())
                .spawn()?;
            let up = crate::util::eventually(10, || socket.exists());
            ensure!(up, "no ssh-agent");
            Ok(Self { dir, process })
        }

        fn socket(&self) -> String {
            self.dir.join("s").display().to_string()
        }

        /// Makes the key NAME and returns its line of `allowed_signers`.
        fn key(&self, name: &str) -> Result<String> {
            let file = self.dir.join(name);
            cmd!(
                "ssh-keygen",
                "-q",
                "-t",
                "ecdsa",
                "-b",
                "384",
                "-N",
                "",
                "-C",
                "",
                "-f",
                &file
            )
            .run()?;
            let public = read(file.with_added_extension("pub"));
            Ok(format!(
                "{SIGNER} namespaces=\"{NAMESPACE}\" {}\n",
                public.trim()
            ))
        }

        /// The agent has only the keys NAMES.
        fn hold(&self, names: &[&str]) -> Result {
            let add = || {
                let mut add = cmd!("ssh-add", "-q");
                add.env("SSH_AUTH_SOCK", self.socket());
                add
            };
            add().arg("-D").run()?;
            for name in names {
                add().arg(self.dir.join(name)).run()?;
            }
            Ok(())
        }
    }

    impl Drop for Agent {
        fn drop(&mut self) {
            let _ = self.process.kill();
            let _ = self.process.wait();
        }
    }

    struct Repo {
        tmp: TempDir,
        agent: Agent,
        version: String,
        built: String,
        notices: String,
        /// The keys `one`, `two` and `new`.
        keys: [String; 3],
    }

    impl Repo {
        fn new() -> Result<Self> {
            let tmp = TempDir::new("release-test")?;
            for dir in [
                "bin",
                "gh",
                "keys",
                "deploy",
                "in/release-x86_64",
                "in/notices",
                "target/rebuilt",
            ] {
                fs::create_dir_all(tmp.join(dir))?;
            }
            let version = "1.0.0".to_owned();
            let gh = tmp.join("bin/gh");
            fs::write(&gh, GH.replace("$V", &version))?;
            fs::set_permissions(gh, fs::Permissions::from_mode(0o755))?;
            let unit = "deploy/ermine-server.service";
            fs::copy(root().join(unit), tmp.join(unit))?;
            fs::write(tmp.join("VERSION"), "1.0.0\n")?;
            fs::write(
                tmp.join("CHANGELOG.md"),
                format!(
                    "# Changelog\n\n## [Unreleased]\n\n## [{version}] - 2026-01-01\n\n- One\n\n## [0.1.0]\n\n- Old\n\n[x]: y\n"
                ),
            )?;

            let mut built = String::new();
            for arch in ROUTERS {
                let mut elf = elf().to_vec();
                if arch == "aarch64" {
                    elf[4] = 2;
                    elf[18] = 183;
                    elf.resize(64, 0);
                }
                elf.extend(field(&version));
                let binary = tmp.join(arch);
                fs::write(&binary, elf)?;
                let dir = tmp.join("in").join(format!("release-{arch}"));
                let ipk =
                    package::package(arch, &version, Some(&binary.display().to_string()), &dir)?;
                let file = package(arch);
                assert!(ipk.ends_with(&file), "{}", ipk.display());
                fs::copy(&ipk, tmp.join("target/rebuilt").join(file))?;
                built += &line(&ipk)?;
            }
            let mut notices = String::new();
            for file in [
                "in/release-x86_64/ermine-x86_64",
                "in/notices/THIRD_PARTY_NOTICES.md",
                "in/notices/RUST_LIBRARY_NOTICES.html",
            ] {
                fs::write(tmp.join(file), [file.as_bytes(), &field(&version)].concat())?;
                let lines = if file.contains("notices") {
                    &mut notices
                } else {
                    &mut built
                };
                *lines += &line(&tmp.join(file))?;
            }
            let agent = Agent::new()?;
            let keys = [agent.key("one")?, agent.key("two")?, agent.key("new")?];
            agent.hold(&["one"])?;
            let repo = Self {
                tmp,
                agent,
                version,
                built,
                notices,
                keys,
            };
            repo.set_keys([0, 1])?;
            repo.last(&[("0.0.9", [0, 1])])?;
            repo.git("init -q")?;
            repo.commit()?;
            repo.git("tag v0.1.0")?;
            Ok(repo)
        }

        fn git(&self, args: &str) -> Result {
            cmd!("git", "-C", self.tmp.path())
                .args(["-c", "user.name=a", "-c", "user.email=a@b.test"])
                .args(args.split(' '))
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .run()
        }

        fn commit(&self) -> Result {
            self.git("add VERSION CHANGELOG.md deploy keys")?;
            self.git("commit -q --allow-empty -m x")
        }

        fn path(&self, name: &str) -> PathBuf {
            self.tmp.join(name)
        }

        fn list(&self, keys: [usize; 2]) -> String {
            keys.map(|k| self.keys[k].as_str()).concat()
        }

        fn set_keys(&self, keys: [usize; 2]) -> Result {
            Ok(fs::write(
                self.path("keys/allowed_signers"),
                self.list(keys),
            )?)
        }

        /// The releases on GitHub with their keys.
        fn last(&self, releases: &[(&str, [usize; 2])]) -> Result {
            // A foreign tag is no release.
            let mut list = "x false\n".to_owned();
            for (version, keys) in releases {
                let prerelease = version.contains('-').to_string();
                list.extend(["v", version, " ", &prerelease, "\n"]);
                fs::write(self.path(&format!("gh/keys-{version}")), self.list(*keys))?;
            }
            Ok(fs::write(self.path("gh/list"), list)?)
        }

        fn withdraw(&self, version: &str) -> Result {
            let list = self.path("gh/list");
            let offered = format!("v{version} false");
            let withdrawn = read(&list).replace(&offered, &format!("v{version} true"));
            Ok(fs::write(list, withdrawn)?)
        }

        /// The signed release 1.0.0-rc.10 in DIR, with CODE after its programs.
        fn candidate(&self, dir: &Path, code: &str) -> Result {
            fs::create_dir_all(dir)?;
            let field = field("1.0.0-rc.10");
            let mut sums = "# ermine 1.0.0-rc.10\n".to_owned();
            for arch in ROUTERS {
                let mut elf = fs::read(self.path(arch))?;
                elf.truncate(elf.len() - field.len());
                let binary = dir.join("binary");
                fs::write(&binary, [&elf, &field[..], code.as_bytes()].concat())?;
                let binary = Some(binary.display().to_string());
                sums += &line(&package::package(
                    arch,
                    "1.0.0-rc.10",
                    binary.as_ref(),
                    dir,
                )?)?;
            }
            let server = dir.join("ermine-x86_64");
            let program = [&b"in/release-x86_64/ermine-x86_64"[..], &field].concat();
            fs::write(&server, [&program, code.as_bytes()].concat())?;
            sums += &line(&server)?;
            for name in NOTICES {
                fs::write(dir.join(name), name)?;
                sums += &line(&dir.join(name))?;
            }
            let file = dir.join("SHA256SUMS");
            fs::write(&file, sums)?;
            let _ = fs::remove_file(dir.join("SHA256SUMS.sig"));
            cmd!("ssh-keygen", "-q", "-Y", "sign", "-n", NAMESPACE, "-f")
                .arg(self.agent.dir.join("one"))
                .arg(file)
                .run()
        }

        fn script(&self, args: &str) -> Command {
            let mut command = cmd!("bash", root().join(".github/release.sh"));
            let path = std::env::var("PATH").unwrap_or_default();
            command
                .args(args.split(' '))
                .current_dir(self.tmp.path())
                .env("PATH", format!("{}:{path}", self.path("bin").display()))
                .env("BUILT", &self.built)
                .env("NOTICE_SUMS", &self.notices);
            command
        }

        fn publish(&self, answer: &str) -> Result {
            Publish {
                root: self.tmp.path(),
                gh: &self.path("bin/gh"),
                agent: &self.agent.socket(),
                repo: "a/b",
                commit: COMMIT,
                version: self.version.parse()?,
                candidate: tagged(&self.script("candidate").text()?)?,
                confirm: &|| Ok(answer.to_owned()),
            }
            .run()
        }

        /// The error of a publication that changes nothing on GitHub.
        fn refused(&self, answer: &str, why: &str) -> Result {
            let error = self.publish(answer).err().ok_or("published")?.to_string();
            assert!(!self.path("gh/release").exists());
            assert!(error.contains(why), "{why}: {error}");
            Ok(())
        }

        /// A router with these keys accepts what was published, which is then withdrawn.
        fn accepted_by(&self, keys: [usize; 2]) -> Result {
            let dir = self.path("gh/release");
            let data = fs::read(dir.join("SHA256SUMS"))?;
            let signature = fs::read(dir.join("SHA256SUMS.sig"))?;
            Signers::parse(&self.list(keys), SIGNER, NAMESPACE)?.verify(&data, &signature)?;
            assert!(Sums::parse(&data)?.signed.is_some());
            fs::remove_dir_all(dir)?;
            Ok(fs::remove_file(self.path("gh/published"))?)
        }
    }

    fn line(file: &Path) -> Result<String> {
        let name = file.file_name().ok_or("no name")?.to_string_lossy();
        Ok(format!("{}  {name}\n", sha256(&fs::read(file)?)))
    }

    #[test]
    fn a_release_is_published_signed() -> Result {
        let repo = Repo::new()?;
        repo.last(&[("1.1.0", [0, 1]), ("0.0.9", [0, 1])])?;
        let version = &repo.version;
        let decided = format!("tag=v{version}\ncandidate=\n");
        assert_eq!(repo.script("decide").text()?, decided);
        repo.script("collect in dist").run()?;
        let attested = repo.built.clone()
            + &line(&repo.path("deploy/ermine-server.service"))?
            + &line(&repo.path("dist/SHA256SUMS"))?;
        assert_eq!(read(repo.path("dist.built")), attested);
        // Files that SHA256SUMS lacks stay out.
        fs::write(repo.path("dist/extra_NOTICES.sh"), "evil")?;
        // An earlier attempt left a draft.
        fs::create_dir(repo.path("gh/release"))?;
        fs::write(repo.path("gh/draft"), "")?;
        repo.publish(version)?;
        let mut files: Vec<_> = fs::read_dir(repo.path("gh/release"))?
            .map(|e| Ok(e?.file_name().to_string_lossy().into_owned()))
            .collect::<Result<_>>()?;
        files.sort();
        let want = [
            "RUST_LIBRARY_NOTICES.html".to_owned(),
            "SHA256SUMS".into(),
            "SHA256SUMS.sig".into(),
            "THIRD_PARTY_NOTICES.md".into(),
            "ermine-keenetic-aarch64.ipk".into(),
            "ermine-keenetic-mipsel.ipk".into(),
            "ermine-server.service".into(),
            "ermine-x86_64".into(),
        ];
        assert_eq!(files, want);
        let log = read(repo.path("gh/log"));
        assert!(log.contains(&format!(" --title {version} ")), "{log}");
        assert!(
            log.contains("- One\n\nAll commits: [since v0.0.9]("),
            "{log}"
        );
        // The release below it, not the newest.
        assert!(log.contains("/compare/v0.0.9...v"), "{log}");
        repo.git(&format!("tag v{version}"))?;
        assert_eq!(repo.script("decide").text()?, "tag=\n");
        assert!(repo.publish(version).is_err(), "published twice");
        // coreutils takes the version for a comment.
        cmd!("sha256sum", "--strict", "--quiet", "--ignore-missing", "-c")
            .arg("SHA256SUMS")
            .current_dir(repo.path("gh/release"))
            .run()?;
        repo.accepted_by([0, 1])
    }

    #[test]
    fn a_release_has_the_hash_of_each_router_program() -> Result {
        let repo = Repo::new()?;
        repo.script("collect in dist").run()?;
        repo.publish(&repo.version)?;
        let release = repo.path("gh/release");
        let file = release.join("SHA256SUMS");
        let sums = read(&file);
        for arch in ROUTERS {
            let line = format!(
                "{}  ermine-keenetic-{arch}\n",
                sha256(&fs::read(repo.path(arch))?)
            );
            assert!(sums.contains(&line), "{sums}");
            fs::write(&file, sums.replace(&line, ""))?;
            let error = check_programs(&release).err().ok_or("a line less")?;
            assert!(error.to_string().contains("has no ermine-keenetic-"));
            let other = format!("{}  ermine-keenetic-{arch}\n", "0".repeat(64));
            fs::write(&file, sums.replace(&line, &other))?;
            assert!(check_programs(&release).is_err(), "another hash");
        }
        Ok(())
    }

    #[test]
    fn only_what_was_built_is_published() -> Result {
        let mut repo = Repo::new()?;
        let version = repo.version.clone();
        let name = package("mipsel");
        let ipk = repo.path("in/release-mipsel").join(&name);
        let good = fs::read(&ipk)?;
        fs::write(&ipk, "evil")?;
        assert!(!repo.script("collect in dist").ok(), "a changed file");
        fs::write(&ipk, &good)?;
        let built = repo.built.clone();
        for (what, lines) in [
            ("a file more", format!("{built}{}  x\n", "0".repeat(64))),
            ("a file less", built.split_inclusive('\n').skip(1).collect()),
            ("no hashes", "\n".to_owned()),
        ] {
            repo.built = lines;
            assert!(!repo.script("collect in dist").ok(), "{what}");
        }
        repo.built = built;
        repo.script("collect in dist").run()?;

        repo.refused("", "not published")?;
        fs::write(repo.path("gh/forged"), "")?;
        repo.refused(&version, "attestation")?;
        fs::remove_file(repo.path("gh/forged"))?;

        let own = repo.path("target/rebuilt").join(&name);
        fs::write(&own, "other")?;
        repo.refused(&version, "another package")?;
        fs::remove_file(&own)?;
        repo.refused(&version, "run `just rebuild`")?;
        fs::write(&own, &good)?;

        let released = repo.path("dist").join(&name);
        fs::write(&released, "evil")?;
        repo.refused(&version, "not the file that was signed")?;
        fs::write(&released, &good)?;
        let sums = repo.path("dist/SHA256SUMS");
        let listed = read(&sums);
        let less: Vec<_> = listed.lines().filter(|l| !l.ends_with(&name)).collect();
        fs::write(&sums, less.join("\n"))?;
        repo.refused(&version, "SHA256SUMS is of ermine")?;
        fs::write(&sums, listed.replace(&version, "0.0.1"))?;
        repo.refused(&version, "SHA256SUMS is of ermine 0.0.1")?;
        fs::write(&sums, listed)?;

        fs::write(repo.path("gh/swapped"), "")?;
        let error = repo.publish(&version).err().ok_or("published")?;
        assert!(error.to_string().contains("DELETE IT"), "{error}");
        Ok(())
    }

    #[test]
    fn a_new_key_never_strands_a_router() -> Result {
        let repo = Repo::new()?;
        repo.script("collect in dist").run()?;
        let version = repo.version.clone();
        let new_keys = format!("{version} with new keys");

        // Another spare, or no earlier release, needs a second look.
        repo.set_keys([0, 2])?;
        repo.refused(&version, "not published")?;
        repo.set_keys([0, 1])?;
        repo.last(&[])?;
        repo.refused(&version, "not published")?;
        repo.publish(&new_keys)?;
        repo.accepted_by([0, 1])?;

        // A new first key: only the spare is known to routers.
        repo.set_keys([2, 1])?;
        repo.last(&[("0.0.9", [0, 1])])?;
        repo.agent.hold(&["new", "one"])?;
        repo.refused(&new_keys, "no key that this version and v0.0.9 accept")?;
        repo.agent.hold(&["new", "two"])?;
        repo.publish(&new_keys)?;
        repo.accepted_by([0, 1])?;

        // A candidate had it, but the newest stable release has not.
        repo.last(&[
            ("0.0.10-rc.1", [2, 1]),
            ("0.0.2", [0, 0]),
            ("0.0.9", [0, 1]),
        ])?;
        repo.publish(&version)?;
        repo.accepted_by([0, 1])?;
        repo.last(&[("0.0.10", [2, 1]), ("0.0.9", [0, 1])])?;
        repo.publish(&version)?;
        repo.accepted_by([2, 0])?;

        // No router gets a withdrawn release any more, but some have it.
        repo.withdraw("0.0.10")?;
        repo.publish(&version)?;
        repo.accepted_by([0, 1])?;
        repo.agent.hold(&["new"])?;
        repo.refused(
            &version,
            "no key that this version and v0.0.10 and v0.0.9 accept",
        )
    }

    #[test]
    fn a_release_waits_for_its_notes() -> Result {
        let repo = Repo::new()?;
        let log = repo.path("CHANGELOG.md");
        let good = read(&log);
        for (from, to) in [
            ("[Unreleased]\n", "[Unreleased]\n\n- Two\n"),
            ("- One\n", "\n"),
        ] {
            fs::write(&log, good.replace(from, to))?;
            assert!(!repo.script("decide").ok(), "{from}");
        }
        fs::write(&log, &good)?;
        assert!(repo.script("decide").ok());
        assert!(notes(repo.tmp.path(), repo.version.parse()?).is_ok());

        // The page would lack the notes of a version that was never released.
        fs::write(&log, good.replace("0.1.0", "0.2.0"))?;
        assert!(!repo.script("decide").ok());

        // The notes of a candidate stay under Unreleased.
        fs::write(repo.path("VERSION"), "1.0.0-rc.3\n")?;
        let candidate = good.replace("[1.0.0] - 2026-01-01", "[Unreleased]");
        let candidate = candidate.replacen("## [Unreleased]\n\n", "", 1);
        fs::write(&log, &candidate)?;
        let decided = "tag=v1.0.0-rc.3\ncandidate=\n";
        assert_eq!(repo.script("decide").text()?, decided);
        assert_eq!(notes(repo.tmp.path(), "1.0.0-rc.3".parse()?)?, "- One");
        for bad in [
            candidate.replace("- One\n", ""),
            // 1.0.0 was bumped, but not released.
            good.replace("[Unreleased]\n", "[Unreleased]\n\n- Two\n"),
        ] {
            fs::write(&log, bad)?;
            assert!(!repo.script("decide").ok());
        }
        Ok(())
    }

    #[test]
    fn the_page_fits_the_release() -> Result {
        let testing = "This release candidate is for testing.";
        for (version, stable, candidate, commits) in [
            ("1.0.0-rc.1", "", "", ""),
            (
                "1.1.0-rc.2",
                "1.0.3",
                "1.1.0-rc.1",
                "All commits: [since v1.0.3](v1.0.3...v1.1.0-rc.2), [since v1.1.0-rc.1](v1.1.0-rc.1...v1.1.0-rc.2).",
            ),
            (
                "1.0.0",
                "",
                "1.0.0-rc.2",
                "All commits: [since v1.0.0-rc.2](v1.0.0-rc.2...v1.0.0).",
            ),
            (
                "1.1.1",
                "1.1.0",
                "",
                "All commits: [since v1.1.0](v1.1.0...v1.1.1).",
            ),
        ] {
            let below = Below {
                stable: stable.parse().ok(),
                candidate: candidate.parse().ok(),
            };
            let page = page("a/b", version.parse()?, below, "- One");
            let page = page.replace("https://github.com/a/b/compare/", "");
            let want = if commits.is_empty() {
                "- One\n\n## Install\n".to_owned()
            } else {
                format!("- One\n\n{commits}\n\n## Update\n")
            };
            assert!(page.contains(&want), "{page}");
            assert_eq!(page.starts_with(testing), version.contains('-'), "{page}");
            let update = page.contains("or run `ermine upgrade --channel testing`.");
            assert_eq!(update, version == "1.1.0-rc.2", "{page}");
            let feed = page.contains("[testing feed](");
            assert_eq!(feed, version == "1.1.0-rc.2", "{page}");
        }
        Ok(())
    }

    #[test]
    fn a_candidate_is_promoted_without_a_build() -> Result {
        let repo = Repo::new()?;
        repo.last(&[
            ("0.0.9", [0, 1]),
            ("1.0.0-rc.2", [0, 1]),
            ("1.0.0-rc.10", [0, 1]),
        ])?;
        repo.script("collect in dist").run()?;
        fs::remove_dir_all(repo.path("target/rebuilt"))?;
        let dir = repo.path("gh/candidate");
        repo.candidate(&dir, "")?;
        repo.git("tag v1.0.0-rc.2")?;
        repo.git("tag v1.0.0-rc.10")?;
        let commit = cmd!("git", "-C", repo.tmp.path(), "rev-parse", "HEAD").text()?;
        fs::write(repo.path("gh/built-from"), commit.trim())?;
        let log = repo.path("CHANGELOG.md");
        fs::write(&log, read(&log) + "\n")?;
        repo.commit()?;
        let decided = "tag=v1.0.0\ncandidate=v1.0.0-rc.10\n";
        assert_eq!(repo.script("decide").text()?, decided);
        repo.publish("1.0.0")?;
        let log = read(repo.path("gh/log"));
        assert!(log.contains("/compare/v1.0.0-rc.10...v1.0.0)"), "{log}");
        repo.accepted_by([0, 1])?;

        // The server binary too.
        let server = repo.path("dist/ermine-x86_64");
        let sums = repo.path("dist/SHA256SUMS");
        let (good, listed) = (fs::read(&server)?, read(&sums));
        let old = line(&server)?;
        fs::write(&server, "other")?;
        fs::write(&sums, listed.replace(&old, &line(&server)?))?;
        repo.refused("1.0.0", "ermine-x86_64: not the program of v1.0.0-rc.10")?;
        fs::write(&server, good)?;
        fs::write(&sums, listed)?;

        repo.candidate(&dir, "other")?;
        repo.refused("1.0.0", "ermine-keenetic-mipsel.ipk: not the program of")?;
        fs::write(dir.join("ermine-keenetic-mipsel.ipk"), "evil")?;
        repo.refused("1.0.0", "not the file that was signed")?;

        // Other code needs its own checks and build. Keys count as code.
        repo.candidate(&dir, "")?;
        repo.set_keys([0, 2])?;
        repo.commit()?;
        let decided = "tag=v1.0.0\ncandidate=\n";
        assert_eq!(repo.script("decide").text()?, decided);
        repo.refused("1.0.0 with new keys", "run `just rebuild`")?;
        // Also if someone moved the tag of the candidate.
        repo.git("tag -f v1.0.0-rc.10")?;
        repo.refused("1.0.0 with new keys", "attestation")
    }

    #[test]
    fn the_feeds_have_the_newest_releases() -> Result {
        let repo = Repo::new()?;
        repo.candidate(&repo.path("gh/candidate"), "")?;
        let gh = || cmd!(repo.path("bin/gh"));
        let out = repo.path("feed");
        let keys = repo.list([0, 1]);
        repo.last(&[("1.0.0-rc.2", [0, 1]), ("1.0.0-rc.10", [0, 1])])?;
        feeds(&gh, &keys, &out)?;
        assert!(!out.join("mipsel").exists(), "there is no stable release");
        for arch in ROUTERS {
            let feed = out.join("testing").join(arch);
            let index = cmd!("gzip", "-dc", feed.join("Packages.gz")).text()?;
            let name = format!("ermine-1.0.0-rc.10-{arch}.ipk");
            let data = fs::read(feed.join(&name))?;
            let end = format!(
                "\nFilename: {name}\nSize: {}\nSHA256sum: {}\n\n",
                data.len(),
                sha256(&data)
            );
            assert!(index.starts_with("Package: ermine\n"), "{index}");
            let line = format!("\nArchitecture: {arch}-3.");
            assert!(index.contains(&line), "{index}");
            assert!(index.ends_with(&end), "{index}");
        }
        for name in NOTICES {
            assert_eq!(read(out.join("testing").join(name)), name);
        }

        // Only the keys of its tag accept it.
        assert!(feeds(&gh, &repo.list([1, 2]), &out).is_err());

        fs::remove_dir_all(&out)?;
        repo.last(&[("1.0.0", [0, 1]), ("1.0.0-rc.10", [0, 1])])?;
        repo.withdraw("1.0.0")?;
        assert!(feeds(&gh, &keys, &out).is_err());
        Ok(())
    }

    #[test]
    fn a_stable_release_takes_the_unreleased_notes() -> Result {
        let first = "## [Unreleased]\n\n- One\n\n[Unreleased]: https://h/r/commits/main\n";
        let one = release_notes(first, "1.0.0".parse()?, "2026-01-02")?;
        assert_eq!(
            one,
            "## [Unreleased]\n\n## [1.0.0] - 2026-01-02\n\n- One\n\n\
             [Unreleased]: https://h/r/compare/v1.0.0...main\n\
             [1.0.0]: https://h/r/releases/tag/v1.0.0\n"
        );
        assert_eq!(release_notes(&one, "1.0.0".parse()?, "2026-01-03")?, one);
        let two = release_notes(&one, "1.1.0".parse()?, "2026-01-03")?;
        assert!(two.contains(
            "[Unreleased]: https://h/r/compare/v1.1.0...main\n\
             [1.1.0]: https://h/r/compare/v1.0.0...v1.1.0\n[1.0.0]:"
        ));
        assert!(release_notes("## [Unreleased]\n", "1.0.0".parse()?, "").is_err());
        Ok(())
    }

    #[test]
    fn the_security_policy_has_the_release_keys() {
        let lines = |file: &str| -> Vec<_> {
            let text = read(root().join(file));
            let keys = text.lines().map(str::trim);
            keys.filter(|l| l.contains(" ecdsa-sha2-"))
                .map(str::to_owned)
                .collect()
        };
        let keys = lines("keys/allowed_signers");
        assert!(keys.len() > 1);
        assert_eq!(lines("SECURITY.md"), keys);
    }

    #[test]
    fn a_refused_bump_changes_nothing() -> Result {
        let repo = Repo::new()?;
        let files = || ["VERSION", "CHANGELOG.md"].map(|name| read(repo.path(name)));
        let link = "[Unreleased]: https://h/r/compare/v0.1.0...main\n";
        fs::write(
            repo.path("CHANGELOG.md"),
            files()[1].replace("[x]: y\n", link),
        )?;
        let before = files();
        // Without notes, and released.
        for version in ["1.1.0", "0.1.0"] {
            assert!(try_version(repo.tmp.path(), version.parse()?).is_err());
            assert_eq!(files(), before, "{version}");
        }
        try_version(repo.tmp.path(), "1.0.0".parse()?)
    }

    #[test]
    fn a_binary_has_its_version_once() -> Result {
        let (from, to) = ("1.0.0-rc.1".parse()?, "1.0.0".parse()?);
        let binary = |more: &str| [&field("1.0.0-rc.1")[..], more.as_bytes()].concat();
        let stamped = [&field("1.0.0")[..], b"agent"].concat();
        assert_eq!(stamp(binary("agent"), from, to)?, stamped);
        assert!(stamp(binary("agent ermine 1.0.0-rc.1"), from, to).is_err());
        assert!(stamp(b"ermine 1.0.0-rc.1 agent".to_vec(), from, to).is_err());
        Ok(())
    }

    #[test]
    fn notes_are_one_section() {
        let log =
            "## [Unreleased]\n\n## [1.2.0] - 2026-01-01\n\n- One\n\n## [1.1.0]\n\n[1.2.0]: x\n";
        assert_eq!(section(log, "1.2.0").as_deref(), Some("- One"));
        assert_eq!(section(log, "1.1.0").as_deref(), Some(""));
        assert_eq!(section(log, "1.0.0"), None);
    }
}
