//! Test machines from `lab.env`: `lab [check [NAME...]]`, `lab ssh NAME [COMMAND...]` or
//! `lab test NAME [CASE...]`.
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::machine;
use crate::util::{Result, Run as _, bail, cmd, ensure, root, var};

/// Prints the state of the machine and fails if it cannot run a test.
const CHECK: &str = r#"
uname -srm
ndmc -c 'show version' 2>/dev/null | sed -n 's/^ *title: /KeeneticOS /p'
awk '/^MemAvailable/ { print "memory: " int($2 / 1024) " MB available" }' /proc/meminfo
echo "load: $(cut -d ' ' -f 1-3 /proc/loadavg)"
pids=$(pidof ermine) && echo "ermine: running, pid $pids"
[ -d /tmp/ermine-lab.lock ] && echo "lock: $(cat /tmp/ermine-lab.lock/owner 2>/dev/null || echo 'no owner')"
bad=0
free=$(df -k /tmp | awk 'END { print int($(NF - 2) / 1024) }')
echo "/tmp: $free MB free"
[ "$free" -ge 32 ] || { echo "problem: /tmp needs 32 MB"; bad=1; }
[ -w /tmp ] || { echo "problem: /tmp is not writable"; bad=1; }
[ -c /dev/net/tun ] || { echo "problem: no /dev/net/tun"; bad=1; }
exit $bad
"#;

#[derive(Debug, Default, PartialEq)]
pub(crate) struct Lab {
    host: String,
    port: String,
    user: String,
    key: String,
    /// An older package or binary to compare with.
    pub(crate) old: String,
    /// An IPv4 address of this host that the machine can reach.
    pub(crate) local: String,
}

impl Lab {
    /// Settings that `lab.env` omits come from the SSH config.
    pub(crate) fn ssh(&self, options: &[&str]) -> Result<Command> {
        let mut ssh = cmd!("ssh", "-o", "ConnectTimeout=10");
        ssh.args(options);
        if !self.port.is_empty() {
            ssh.args(["-p", &self.port]);
        }
        if !self.user.is_empty() {
            ssh.args(["-l", &self.user]);
        }
        if !self.key.is_empty() {
            let key = home(&self.key);
            ensure!(Path::new(&key).is_file(), "no key file {key}");
            ssh.args(["-o", "IdentitiesOnly=yes", "-i", &key]);
        }
        ssh.args(["--", &self.host]);
        Ok(ssh)
    }

    pub(crate) fn old_file(&self) -> PathBuf {
        home(&self.old).into()
    }
}

fn home(path: &str) -> String {
    match path.strip_prefix("~/") {
        Some(rest) => format!("{}/{rest}", var("HOME")),
        None => path.to_owned(),
    }
}

fn parse(text: &str) -> Result<BTreeMap<String, Lab>> {
    let mut labs = BTreeMap::<String, Lab>::new();
    for (index, line) in text.lines().enumerate() {
        let (line, number) = (line.trim(), index + 1);
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((name, value)) = line.split_once('=') else {
            bail!("lab.env:{number}: expected NAME_HOST=VALUE");
        };
        let Some((name, setting)) = name.trim().rsplit_once('_') else {
            bail!("lab.env:{number}: expected NAME_HOST=VALUE");
        };
        let lab = labs.entry(name.to_lowercase()).or_default();
        let slot = match setting {
            "HOST" => &mut lab.host,
            "PORT" => &mut lab.port,
            "USER" => &mut lab.user,
            "KEY" => &mut lab.key,
            "OLD" => &mut lab.old,
            "LOCAL" => &mut lab.local,
            _ => bail!("lab.env:{number}: expected _HOST, _PORT, _USER, _KEY, _OLD or _LOCAL"),
        };
        ensure!(slot.is_empty(), "lab.env:{number}: set twice");
        value.trim().trim_matches('"').clone_into(slot);
    }
    for (name, lab) in &labs {
        ensure!(!lab.host.is_empty(), "lab.env: {name} has no host");
    }
    ensure!(!labs.is_empty(), "lab.env has no labs");
    Ok(labs)
}

fn check(lab: &Lab) -> Result {
    match lab
        .ssh(&["-o", "BatchMode=yes"])?
        .arg(CHECK)
        .status()?
        .code()
    {
        Some(0) => Ok(()),
        Some(255) => bail!("cannot connect"),
        _ => bail!("not ready"),
    }
}

/// Checks every lab, also after a failure.
fn check_all<'a>(labs: impl Iterator<Item = (&'a String, &'a Lab)>) -> Result {
    let mut failed = Vec::new();
    for (name, lab) in labs {
        println!("== {name}");
        match check(lab) {
            Ok(()) => println!("ready"),
            Err(e) => {
                println!("problem: {e}");
                failed.push(name.as_str());
            }
        }
    }
    ensure!(
        failed.is_empty(),
        "labs with problems: {}",
        failed.join(", ")
    );
    Ok(())
}

pub(crate) fn run(args: &[String]) -> Result {
    let Ok(text) = fs::read_to_string(root().join("lab.env")) else {
        bail!("no lab.env: copy lab.env.example");
    };
    let labs = parse(&text)?;
    let find = |name: &String| {
        labs.get_key_value(&name.to_lowercase()).ok_or_else(|| {
            let known: Vec<_> = labs.keys().map(String::as_str).collect();
            format!("no lab '{name}' in lab.env, only: {}", known.join(", "))
        })
    };
    match args.split_first().map(|(c, rest)| (c.as_str(), rest)) {
        None | Some(("check", [])) => check_all(labs.iter()),
        Some(("check", names)) => {
            let chosen = names
                .iter()
                .map(find)
                .collect::<std::result::Result<Vec<_>, _>>()?;
            check_all(chosen.into_iter())
        }
        Some(("ssh", [name, command @ ..])) => find(name)?.1.ssh(&[])?.args(command).run(),
        Some(("test", [name, cases @ ..])) => {
            let (name, lab) = find(name)?;
            check(lab)?;
            machine::test(name, lab, cases)
        }
        _ => bail!("usage: lab [check [NAME...]] | ssh NAME [COMMAND...] | test NAME [CASE...]"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn several_labs() {
        let labs = parse(include_str!("../../lab.env.example")).unwrap();
        assert_eq!(labs.keys().collect::<Vec<_>>(), ["router", "server"]);
        let ssh = labs["server"].ssh(&[]).unwrap();
        let args: Vec<_> = ssh.get_args().collect();
        assert_eq!(args, ["-o", "ConnectTimeout=10", "--", "test-server"]);
        assert_eq!(labs["router"].port, "222");
    }

    #[test]
    fn mistakes_are_refused() {
        for text in [
            "",
            "A",
            "A=1",
            "A_PORT=22",
            "A_HOST=a\nA_PASSWORD=b",
            "A_HOST=a\na_HOST=b",
        ] {
            assert!(parse(text).is_err(), "{text:?}");
        }
    }
}
