//! A throwaway Headscale with its own test CA, for the labs: `HEADSCALE_BIN` or the pinned
//! release, downloaded once.
use std::fs::{self, File};
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::Stdio;

use rustix::process::{Pid, Signal, kill_process};
use serde_json::Value;

use crate::util::{
    Result, Run as _, bail, cache_dir, cmd, ensure, eventually, fetch_pinned, find, read, sh, var,
    write_private,
};

// renovate: datasource=github-release-attachments depName=juanfont/headscale
const AMD64: &str =
    "v0.29.9@sha256:b40becb5d94675a05fa7ec11a5ccd0c5c92ecaf03aee80afd3b0c05ef1cfe746";
// renovate: datasource=github-release-attachments depName=juanfont/headscale
const ARM64: &str =
    "v0.29.9@sha256:06a6bd3a64847786bac16c1ee27a9fbd77e9bdeae2341c53b076e32acf30cea9";

#[test]
fn both_pins_have_one_version() {
    assert_eq!(AMD64.split('@').next(), ARM64.split('@').next());
}

/// `HEADSCALE_BIN`, or the pinned release from the cache.
pub(crate) fn binary() -> Result<PathBuf> {
    let given = var("HEADSCALE_BIN");
    if !given.is_empty() {
        return Ok(given.into());
    }
    let (arch, pin) = match std::env::consts::ARCH {
        "x86_64" => ("amd64", AMD64),
        "aarch64" => ("arm64", ARM64),
        arch => bail!("no pinned Headscale for {arch}; set HEADSCALE_BIN"),
    };
    let (version, hash) = pin.split_once("@sha256:").ok_or("Headscale pin")?;
    let number = &version[1..];
    let out = cache_dir().join("headscale");
    let releases = "https://github.com/juanfont/headscale/releases/download";
    let url = format!("{releases}/{version}/headscale_{number}_linux_{arch}");
    fetch_pinned(&url, hash, &out)?;
    fs::set_permissions(&out, fs::Permissions::from_mode(0o755))?;
    Ok(out)
}

#[derive(Default)]
pub(crate) struct Options<'a> {
    /// derp.yaml in place of the embedded DERP server.
    pub(crate) derp_map: Option<&'a str>,
    /// Run the embedded server too, for regions of `derp_map` that name it.
    pub(crate) derp_server: bool,
    pub(crate) policy: Option<Value>,
    /// More DNS names in the certificate.
    pub(crate) names: &'a [&'a str],
    /// Listen here instead of on the server's address.
    pub(crate) listen: Option<&'a str>,
    /// The tailnet's name servers instead of 1.1.1.1.
    pub(crate) nameservers: &'a [&'a str],
    /// Split DNS, as the body of a YAML map.
    pub(crate) split: &'a str,
}

#[derive(Clone)]
pub(crate) struct Headscale {
    binary: PathBuf,
    pub(crate) work: PathBuf,
    pub(crate) url: String,
}

impl Headscale {
    /// Writes certificates and configuration for https://ADDR:PORT into WORK.
    pub(crate) fn prepare(work: &Path, addr: &str, port: u16, options: &Options) -> Result<Self> {
        let v6 = addr.contains(':');
        let host = if v6 {
            format!("[{addr}]")
        } else {
            addr.to_owned()
        };
        let hs = Self {
            binary: binary()?,
            work: work.to_owned(),
            url: format!("https://{host}:{port}"),
        };
        fs::create_dir_all(work)?;
        let names = options.names.iter().map(|n| format!(",DNS:{n}"));
        let names = names.collect::<Vec<_>>().concat();
        fs::write(
            hs.file("server.ext"),
            format!(
                "subjectAltName=DNS:localhost,IP:127.0.0.1,IP:{addr}{names}\n\
                 extendedKeyUsage=serverAuth\nbasicConstraints=critical,CA:FALSE\n\
                 keyUsage=critical,digitalSignature,keyEncipherment\n"
            ),
        )?;
        sh("openssl req -x509 -newkey rsa:2048 -nodes -keyout ca.key -out ca.crt -days 2 -subj /CN=Ermine-Test-CA \
                -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign,cRLSign
            openssl req -newkey rsa:2048 -nodes -keyout server.key -out server.csr -subj /CN=localhost
            openssl x509 -req -in server.csr -CA ca.crt -CAkey ca.key -CAcreateserial -out server.crt -days 2 -extfile server.ext
            rm ca.key server.csr")
            .current_dir(work)
            .text()?;
        fs::write(hs.file("derp.yaml"), options.derp_map.unwrap_or_default())?;
        let mut policy = String::new();
        if let Some(value) = &options.policy {
            hs.set_policy(value)?;
            policy = hs.file("policy.json").display().to_string();
        }
        let embedded = options.derp_map.is_none();
        let dir = work.display();
        let maps = if embedded {
            String::new()
        } else {
            format!("{dir}/derp.yaml")
        };
        let listen = options
            .listen
            .map_or_else(|| format!("{host}:{port}"), str::to_owned);
        let serve = embedded || options.derp_server;
        let nameservers = match options.nameservers {
            [] => "1.1.1.1".to_owned(),
            list => list.join(", "),
        };
        let family = if v6 { "ipv6" } else { "ipv4" };
        fs::write(
            hs.file("config.yaml"),
            format!(
                r#"server_url: "{url}"
listen_addr: "{listen}"
metrics_listen_addr: 127.0.0.1:0
grpc_listen_addr: 127.0.0.1:0
unix_socket: {dir}/headscale.sock
unix_socket_permission: "0700"
noise:
  private_key_path: {dir}/noise.key
prefixes:
  v4: 100.64.0.0/10
  v6: fd7a:115c:a1e0::/48
  allocation: sequential
derp:
  server:
    enabled: {serve}
    region_id: 999
    region_code: lab
    region_name: Lab
    stun_listen_addr: "{host}:3478"
    private_key_path: {dir}/derp.key
    automatically_add_embedded_derp_region: {embedded}
    {family}: {addr}
  urls: []
  paths: [{maps}]
  auto_update_enabled: false
disable_check_updates: true
database:
  type: sqlite
  sqlite:
    path: {dir}/db.sqlite
tls_cert_path: {dir}/server.crt
tls_key_path: {dir}/server.key
policy:
  mode: file
  path: "{policy}"
dns:
  magic_dns: true
  base_domain: example.test
  nameservers:
    global: [{nameservers}]
    split: {{{split}}}
logtail:
  enabled: false
"#,
                url = hs.url,
                split = options.split
            ),
        )?;
        Ok(hs)
    }

    fn file(&self, name: &str) -> PathBuf {
        self.work.join(name)
    }

    pub(crate) fn ca(&self) -> String {
        self.file("ca.crt").display().to_string()
    }

    pub(crate) fn set_policy(&self, policy: &Value) -> Result {
        Ok(fs::write(self.file("policy.json"), policy.to_string())?)
    }

    /// Starts the server in the background and waits until it answers.
    pub(crate) fn start(&self) -> Result {
        let version = cmd!(&self.binary, "version").text()?;
        let want = &AMD64[1..AMD64.find('@').unwrap_or(0)];
        ensure!(
            version.contains(want),
            "Headscale {want} is required, not {}",
            version.trim()
        );
        let log = File::options()
            .create(true)
            .append(true)
            .open(self.file("log"))?;
        let child = cmd!(&self.binary, "--config", self.file("config.yaml"), "serve")
            .stdin(Stdio::null())
            .stdout(log.try_clone()?)
            .stderr(log)
            .spawn()?;
        fs::write(self.file("pid"), child.id().to_string())?;
        let health = format!("{}/health", self.url);
        ensure!(
            eventually(20, || cmd!("curl", "-fsS", "--cacert", self.ca(), &health)
                .ok()),
            "Headscale did not start:\n{}",
            self.logs()
        );
        Ok(())
    }

    fn logs(&self) -> String {
        read(self.file("log"))
    }

    fn pid(&self) -> Option<Pid> {
        Pid::from_raw(read(self.file("pid")).parse().ok()?)
    }

    fn signal(&self, signal: Signal) -> Result {
        Ok(kill_process(
            self.pid().ok_or("Headscale is not running")?,
            signal,
        )?)
    }

    pub(crate) fn reload(&self) -> Result {
        self.signal(Signal::HUP)
    }

    pub(crate) fn stop(&self) {
        let Some(pid) = self.pid() else { return };
        let _ = self.signal(Signal::TERM);
        let stat = format!("/proc/{}/stat", pid.as_raw_nonzero());
        // Our own child stays a zombie.
        eventually(5, || find(r"\) ([^Z])", &read(&stat)).is_none());
        let _ = fs::remove_file(self.file("pid"));
    }

    pub(crate) fn cli(&self, args: &[&str]) -> Result<String> {
        cmd!(&self.binary, "--config", self.file("config.yaml"))
            .args(args)
            .text()
    }

    fn list(&self, what: &str) -> Result<Vec<Value>> {
        let list = self.cli(&[what, "list", "-o", "json"])?;
        // No entries are `null`.
        Ok(serde_json::from_str::<Option<Vec<Value>>>(&list)?.unwrap_or_default())
    }

    pub(crate) fn nodes(&self) -> Result<Vec<Value>> {
        self.list("nodes")
    }

    /// The registered node, waiting for it.
    pub(crate) fn node(&self, name: &str) -> Result<Value> {
        let mut node = None;
        eventually(20, || {
            let nodes = self.nodes().unwrap_or_default();
            node = nodes
                .into_iter()
                .find(|n| n["given_name"] == name || n["name"] == name);
            node.is_some()
        });
        node.ok_or_else(|| format!("{name} never registered").into())
    }

    fn address(&self, name: &str, v6: bool) -> Result<String> {
        let node = self.node(name)?;
        let addresses = node["ip_addresses"].as_array().into_iter().flatten();
        let mut addresses = addresses.filter_map(Value::as_str);
        let found = addresses.find(|a| a.contains(':') == v6);
        Ok(found
            .ok_or_else(|| format!("{name} has no address"))?
            .to_owned())
    }

    /// IPv4.
    pub(crate) fn ip(&self, name: &str) -> Result<String> {
        self.address(name, false)
    }

    pub(crate) fn ip6(&self, name: &str) -> Result<String> {
        self.address(name, true)
    }

    pub(crate) fn id(&self, name: &str) -> Result<String> {
        let id = &self.node(name)?["id"];
        Ok(id.as_str().map_or_else(|| id.to_string(), str::to_owned))
    }

    pub(crate) fn approve(&self, name: &str, routes: &str) -> Result {
        let id = self.id(name)?;
        self.cli(&["nodes", "approve-routes", "-i", &id, "-r", routes])?;
        Ok(())
    }

    pub(crate) fn auth_key(&self) -> Result<String> {
        self.new_key(&[])
    }

    fn new_key(&self, flags: &[&str]) -> Result<String> {
        if self.list("users")?.is_empty() {
            self.cli(&["users", "create", "test"])?;
        }
        let key = self.cli(&[&["preauthkeys", "create", "--user", "1"], flags].concat())?;
        Ok(key.trim().to_owned())
    }

    pub(crate) fn key_file(&self, file: &Path) -> Result {
        write_private(file, &(self.auth_key()? + "\n"))
    }

    /// A reusable key whose nodes Headscale deletes on logout.
    pub(crate) fn ephemeral_key_file(&self, file: &Path) -> Result {
        let key = self.new_key(&["--ephemeral", "--reusable"])?;
        write_private(file, &(key + "\n"))
    }
}
