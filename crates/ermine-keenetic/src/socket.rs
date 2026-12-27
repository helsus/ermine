//! ndm's core socket, with the protocol of `ndmc`.
// Binary XML: a byte (position << 6 | kind), then name and value, each a BE u32 length and bytes.
use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::{Duration, Instant};

pub(super) const PATH: &str = "/var/run/ndm.core.socket";

const CHILD: u8 = 0;
const ATTR: u8 = 1;
const SIBLING: u8 = 2;
const END: u8 = 3;
const ELEMENT: u8 = 1;

const MAX_BYTES: usize = 1 << 20;
const MAX_DEPTH: usize = 32;

#[derive(Debug)]
pub(super) enum Error {
    Refused(String),
    /// Not connected or not written: the command did not run.
    Unsent(String),
    /// Written, but no usable answer: the command may have run.
    Lost(String),
}

#[derive(Debug, Default, PartialEq)]
pub(super) struct Node {
    name: String,
    value: String,
    attrs: Vec<(String, String)>,
    children: Vec<Node>,
}

#[allow(clippy::cast_possible_truncation)] // Our own short command words.
fn put(out: &mut Vec<u8>, position: u8, name: &str, value: &str) {
    out.push(position << 6 | if position == ATTR { 0 } else { ELEMENT });
    for s in [name, value] {
        out.extend_from_slice(&(s.len() as u32).to_be_bytes());
        out.extend_from_slice(s.as_bytes());
    }
}

fn request(cmd: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(64 + cmd.len());
    put(&mut out, CHILD, "request", "");
    put(&mut out, ATTR, "host", "ermine");
    put(&mut out, ATTR, "name", "root");
    put(&mut out, CHILD, "parse", cmd);
    put(&mut out, ATTR, "user", "root");
    out.push(END << 6);
    out
}

struct Wire<'a> {
    stream: &'a UnixStream,
    deadline: Instant,
    buf: Vec<u8>,
    at: usize,
    total: usize,
}

impl Wire<'_> {
    fn fill(&mut self) -> Result<(), String> {
        let left = self.deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err("timed out".to_owned());
        }
        self.stream
            .set_read_timeout(Some(left))
            .map_err(|e| e.to_string())?;
        self.buf.resize(4096, 0);
        self.at = 0;
        let mut reader = self.stream;
        match reader.read(&mut self.buf) {
            Ok(0) => {
                self.buf.clear();
                Err("closed".to_owned())
            }
            Ok(n) => {
                self.buf.truncate(n);
                self.total += n;
                if self.total > MAX_BYTES {
                    return Err("answer too long".to_owned());
                }
                Ok(())
            }
            Err(e) => {
                self.buf.clear();
                Err(e.to_string())
            }
        }
    }

    fn bytes(&mut self, n: usize, out: &mut Vec<u8>) -> Result<(), String> {
        let mut left = n;
        while left > 0 {
            if self.at == self.buf.len() {
                self.fill()?;
            }
            let take = left.min(self.buf.len() - self.at);
            out.extend_from_slice(&self.buf[self.at..self.at + take]);
            self.at += take;
            left -= take;
        }
        Ok(())
    }

    fn byte(&mut self) -> Result<u8, String> {
        if self.at == self.buf.len() {
            self.fill()?;
        }
        self.at += 1;
        Ok(self.buf[self.at - 1])
    }

    fn string(&mut self) -> Result<String, String> {
        let len = [self.byte()?, self.byte()?, self.byte()?, self.byte()?];
        let n = u32::from_be_bytes(len) as usize;
        if n > MAX_BYTES {
            return Err("string too long".to_owned());
        }
        let mut raw = Vec::with_capacity(n.min(4096));
        self.bytes(n, &mut raw)?;
        Ok(String::from_utf8(raw)
            .unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned()))
    }

    // The END at depth two also closes the root: ndm sends no second one.
    fn document(&mut self) -> Result<Node, String> {
        let mut stack: Vec<Node> = Vec::new();
        loop {
            let head = self.byte()?;
            let position = head >> 6;
            if position == END {
                if stack.len() <= 2 {
                    break;
                }
                close(&mut stack);
                continue;
            }
            let (name, value) = (self.string()?, self.string()?);
            if position == ATTR {
                stack
                    .last_mut()
                    .ok_or("attribute without a node")?
                    .attrs
                    .push((name, value));
                continue;
            }
            if position == SIBLING {
                if stack.len() < 2 {
                    return Err("sibling of the root".to_owned());
                }
                close(&mut stack);
            }
            if stack.len() >= MAX_DEPTH {
                return Err("too deep".to_owned());
            }
            stack.push(Node {
                name,
                value,
                ..Node::default()
            });
        }
        while stack.len() > 1 {
            close(&mut stack);
        }
        stack.pop().ok_or_else(|| "empty answer".to_owned())
    }
}

fn close(stack: &mut Vec<Node>) {
    if let Some(node) = stack.pop()
        && let Some(parent) = stack.last_mut()
    {
        parent.children.push(node);
    }
}

/// One connection per command, so a CLI mode lasts only for that command.
pub(super) fn run(path: &Path, cmd: &str, timeout: Duration) -> Result<String, Error> {
    let stream =
        ermine_core::helper::connect_unix(path).map_err(|e| Error::Unsent(e.to_string()))?;
    let mut wire = Wire {
        stream: &stream,
        deadline: Instant::now() + timeout,
        buf: Vec::new(),
        at: 0,
        total: 0,
    };
    let send = |stream: &UnixStream| {
        stream.set_write_timeout(Some(timeout))?;
        let mut writer = stream;
        writer.write_all(&request(cmd))
    };
    send(&stream).map_err(|e| Error::Unsent(e.to_string()))?;
    let root = wire.document().map_err(Error::Lost)?;
    if root.name != "response" {
        return Err(Error::Lost(format!("answer is {:?}", root.name)));
    }
    if let Some(refused) = root
        .children
        .iter()
        .find(|c| matches!(c.name.as_str(), "error" | "critical"))
    {
        return Err(Error::Refused(notice(refused)));
    }
    // After `continued`, ndm sends nothing unasked.
    let mut text = String::new();
    render(&root.children, 0, &mut text);
    Ok(text)
}

// A message's text sits in a nameless child; config lines repeat it as the value.
fn body(node: &Node) -> &str {
    node.children
        .iter()
        .find(|c| c.name.is_empty())
        .map_or(node.value.as_str(), |c| c.value.as_str())
}

fn attr<'a>(node: &'a Node, name: &str) -> Option<&'a str> {
    node.attrs
        .iter()
        .find(|(k, _)| k == name)
        .map(|(_, v)| v.as_str())
}

fn notice(node: &Node) -> String {
    match (attr(node, "ident"), attr(node, "code")) {
        (Some(ident), Some(code)) if node.name != "message" => {
            format!("{ident} {}[{code}]: {}", node.name, body(node))
        }
        (Some(ident), _) => format!("{ident}: {}", body(node)),
        _ => body(node).to_owned(),
    }
}

fn render(nodes: &[Node], depth: usize, out: &mut String) {
    for node in nodes {
        match node.name.as_str() {
            "prompt" | "continued" => continue,
            "message" | "warning" => {
                push_indent(out, depth);
                out.push_str(&notice(node));
                out.push('\n');
                continue;
            }
            _ => {}
        }
        push_indent(out, depth);
        out.push_str(&node.name);
        for (k, v) in node.attrs.iter().filter(|(_, v)| !v.is_empty()) {
            out.push_str(", ");
            out.push_str(k);
            out.push_str(" = ");
            out.push_str(v);
        }
        out.push_str(": ");
        out.push_str(&node.value);
        out.push('\n');
        render(&node.children, depth + 1, out);
    }
}

fn push_indent(out: &mut String, depth: usize) {
    out.extend(std::iter::repeat_n("  ", depth));
}

#[cfg(test)]
mod tests {
    use super::*;
    use ermine_core::testing::TempDir;
    use std::os::unix::net::UnixListener;

    fn close_up(out: &mut Vec<u8>) {
        out.push(END << 6);
    }

    fn scratch(tag: &str) -> TempDir {
        TempDir::new(&format!("ndm-{tag}")).unwrap()
    }

    fn serve(tag: &str, replies: Vec<Vec<u8>>) -> (TempDir, std::thread::JoinHandle<Vec<Vec<u8>>>) {
        let dir = scratch(tag);
        let listener = UnixListener::bind(dir.join("core")).unwrap();
        let server = std::thread::spawn(move || {
            let (mut peer, _) = listener.accept().unwrap();
            let mut asked = Vec::new();
            for reply in replies {
                let mut buf = [0u8; 512];
                let n = peer.read(&mut buf).unwrap();
                asked.push(buf[..n].to_vec());
                peer.write_all(&reply).unwrap();
            }
            asked
        });
        (dir, server)
    }

    fn reply_of(build: impl FnOnce(&mut Vec<u8>)) -> Vec<u8> {
        let mut out = Vec::new();
        put(&mut out, CHILD, "response", "");
        build(&mut out);
        close_up(&mut out);
        out
    }

    const WAIT: Duration = Duration::from_secs(5);

    #[test]
    #[allow(clippy::cast_possible_truncation)]
    fn request_is_what_ndmc_sends() {
        let mut want = Vec::new();
        for (head, name, value) in [
            (0x01, "request", ""),
            (0x40, "host", "ermine"),
            (0x40, "name", "root"),
            (0x01, "parse", "show version"),
            (0x40, "user", "root"),
        ] {
            want.push(head);
            for s in [name, value] {
                want.extend_from_slice(&(s.len() as u32).to_be_bytes());
                want.extend_from_slice(s.as_bytes());
            }
        }
        want.push(0xc0);
        assert_eq!(request("show version"), want);
    }

    #[test]
    fn tree_renders_as_ndmc_text() {
        let reply = reply_of(|o| {
            put(o, CHILD, "policy", "");
            put(o, ATTR, "name", "Policy0");
            put(o, ATTR, "description", "Guests");
            put(o, ATTR, "comment", "");
            put(o, CHILD, "mark", "ffffaaa");
            put(o, SIBLING, "route4", "");
            put(o, CHILD, "route", "");
            put(o, CHILD, "destination", "0.0.0.0/0");
            close_up(o);
            close_up(o);
            put(o, SIBLING, "table6", "4096");
            close_up(o);
            put(o, SIBLING, "prompt", "(config)");
        });
        let (dir, server) = serve("tree", vec![reply]);
        let text = run(&dir.join("core"), "show ip policy", WAIT).unwrap();
        assert_eq!(
            text,
            "policy, name = Policy0, description = Guests: \n  mark: ffffaaa\n  route4: \n    route: \n\
             \x20     destination: 0.0.0.0/0\n  table6: 4096\n"
        );
        server.join().unwrap();
    }

    #[test]
    fn config_lines_and_messages_are_plain_text() {
        let reply = reply_of(|o| {
            put(o, CHILD, "message", "! a line");
            put(o, CHILD, "", "! a line");
            close_up(o);
            put(o, SIBLING, "message", "");
            put(o, ATTR, "code", "1");
            put(o, ATTR, "ident", "Dns::Manager");
            put(o, CHILD, "", "added.");
            close_up(o);
            put(o, SIBLING, "prompt", "(config)");
        });
        let (dir, server) = serve("msg", vec![reply]);
        let text = run(&dir.join("core"), "x", WAIT).unwrap();
        assert_eq!(text, "! a line\nDns::Manager: added.\n");
        server.join().unwrap();
    }

    #[test]
    fn bytes_that_are_not_utf8_are_replaced() {
        let mut reply = reply_of(|o| put(o, CHILD, "name", "a?b"));
        let at = reply.iter().rposition(|b| *b == b'?').unwrap();
        reply[at] = 0xff;
        let (dir, server) = serve("lossy", vec![reply]);
        let text = run(&dir.join("core"), "x", WAIT).unwrap();
        assert_eq!(text, "name: a\u{fffd}b\n");
        server.join().unwrap();
    }

    #[test]
    fn an_error_node_is_a_refusal() {
        let reply = reply_of(|o| {
            put(o, CHILD, "error", "");
            put(o, ATTR, "code", "7405600");
            put(o, ATTR, "ident", "Command::Base");
            put(o, CHILD, "", "no such command: nonsense.");
            close_up(o);
            put(o, SIBLING, "prompt", "(config)");
        });
        let (dir, server) = serve("err", vec![reply]);
        match run(&dir.join("core"), "show nonsense", WAIT) {
            Err(Error::Refused(e)) => {
                assert_eq!(
                    e,
                    "Command::Base error[7405600]: no such command: nonsense."
                );
            }
            other => panic!("{other:?}"),
        }
        server.join().unwrap();
    }

    #[test]
    fn a_continued_answer_ends_at_its_first_part() {
        let reply = reply_of(|o| {
            put(o, CHILD, "a", "1");
            put(o, SIBLING, "continued", "yes");
        });
        let (dir, server) = serve("cont", vec![reply]);
        assert_eq!(run(&dir.join("core"), "show big", WAIT).unwrap(), "a: 1\n");
        server.join().unwrap();
    }

    #[test]
    fn a_silent_or_closing_server_loses_the_answer() {
        let (dir, server) = serve("cut", vec![vec![1, 0, 0]]);
        assert!(matches!(
            run(&dir.join("core"), "x", WAIT),
            Err(Error::Lost(_))
        ));
        server.join().unwrap();

        let dir = scratch("hang");
        let _listener = UnixListener::bind(dir.join("core")).unwrap();
        let start = Instant::now();
        let r = run(&dir.join("core"), "x", Duration::from_millis(50));
        assert!(matches!(r, Err(Error::Lost(_))));
        assert!(start.elapsed() < Duration::from_secs(2));
        assert!(matches!(
            run(&scratch("none").join("core"), "x", WAIT),
            Err(Error::Unsent(_))
        ));
    }

    #[test]
    fn a_hostile_answer_stays_bounded() {
        let mut huge = vec![1u8];
        huge.extend_from_slice(&u32::MAX.to_be_bytes());
        let (dir, server) = serve("huge", vec![huge]);
        assert!(matches!(
            run(&dir.join("core"), "x", WAIT),
            Err(Error::Lost(_))
        ));
        server.join().unwrap();

        let mut deep = Vec::new();
        for _ in 0..=MAX_DEPTH {
            put(&mut deep, CHILD, "n", "");
        }
        let (dir, server) = serve("deep", vec![deep]);
        assert!(matches!(
            run(&dir.join("core"), "x", WAIT),
            Err(Error::Lost(_))
        ));
        server.join().unwrap();

        let mut other = Vec::new();
        put(&mut other, CHILD, "event", "");
        close_up(&mut other);
        let (dir, server) = serve("other", vec![other]);
        assert!(matches!(
            run(&dir.join("core"), "x", WAIT),
            Err(Error::Lost(_))
        ));
        server.join().unwrap();
    }

    #[test]
    #[ignore = "needs ndm"]
    fn real_ndm_prints_what_ndmc_prints() {
        let lines = |text: &str| -> Vec<String> {
            crate::clean(text)
                .lines()
                .map(str::trim)
                .filter(|l| !l.is_empty())
                .map(str::to_owned)
                .collect()
        };
        let ndmc = crate::detect().expect("ndmc");
        let printed = |cmd: &str| {
            let out = std::process::Command::new(&ndmc)
                .args(["-c", cmd])
                .output()
                .unwrap();
            lines(&String::from_utf8_lossy(&out.stdout))
        };
        // Not `show version`: ndmc wraps long values there.
        for cmd in [
            "show ip name-server",
            "show ip policy",
            "show rc ip policy",
            "show rc ip name-server",
            "show rc interface OpkgTun0",
        ] {
            let ours = lines(&run(Path::new(PATH), cmd, WAIT).unwrap_or_else(|e| panic!("{e:?}")));
            let theirs = printed(cmd);
            if let Some(i) = ours.iter().zip(&theirs).position(|(a, b)| a != b) {
                panic!("{cmd}: {:?} vs {:?}", ours[i], theirs[i]);
            }
            assert_eq!(ours.len(), theirs.len(), "{cmd}: line count");
        }

        // Never print the full config: it holds secrets.
        let full = printed("show running-config");
        let of_interest = |l: &&String| {
            [
                "description",
                "security-level",
                "ip address",
                "ip mtu",
                "ip global",
                "ip tcp",
            ]
            .iter()
            .any(|p| l.starts_with(p))
                || *l == "up"
        };
        let of_interest =
            |l: &&String| of_interest(l) && *l != "ip mtu 1500" && *l != "security-level public";
        let mut ndm = crate::Ndmc(ndmc.clone());
        for entry in std::fs::read_dir("/sys/class/net").unwrap() {
            let name = entry.unwrap().file_name().into_string().unwrap();
            let Some(iface) = crate::ndm_interface(&name) else {
                continue;
            };
            let narrow = crate::interface_config(&mut ndm, &iface).unwrap();
            let head = format!("interface {iface}");
            let mut want: Vec<&String> = full
                .iter()
                .skip_while(|l| **l != head)
                .skip(1)
                .take_while(|l| *l != "!")
                .filter(of_interest)
                .collect();
            let got = lines(&narrow);
            let mut got: Vec<&String> = got.iter().filter(of_interest).collect();
            want.sort();
            got.sort();
            assert_eq!(got.len(), want.len(), "{iface}: line count");
            // ndm drops the quotes from a single word.
            for (a, b) in got.iter().zip(&want) {
                assert!(
                    a.replace('"', "") == b.replace('"', ""),
                    "{iface}: a line differs"
                );
            }
            println!("{iface}: {} lines agree", got.len());
        }
    }
}
