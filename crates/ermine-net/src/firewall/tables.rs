//! Notices a rewritten legacy iptables table by one getsockopt, without running iptables.

use std::io;
use std::os::fd::{AsFd, OwnedFd};

// struct ipt_getinfo and ip6t_getinfo: 32 name bytes, 13 native u32 fields.
const INFO_LEN: usize = 84;

fn read(socket: &OwnedFd, v6: bool, table: &str) -> io::Result<(u32, u32)> {
    if table.len() >= 32 || table.as_bytes().contains(&0) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let mut info = [0; INFO_LEN];
    info[..table.len()].copy_from_slice(table.as_bytes());
    ermine_core::underlay::table_info(socket.as_fd(), v6, &mut info)?;
    let words = info.as_chunks::<4>().0;
    Ok((u32::from_ne_bytes(words[19]), u32::from_ne_bytes(words[20])))
}

pub struct Tables {
    socket: OwnedFd,
    v6: bool,
    family: super::Family,
    seen: Vec<(&'static str, (u32, u32))>,
}

impl Tables {
    pub fn new(v6: bool, names: &[&'static str]) -> Option<Self> {
        use rustix::net::{AddressFamily, SocketFlags, SocketType, ipproto, socket_with};
        if ermine_core::helper::remote() {
            return None;
        }
        let domain = if v6 {
            AddressFamily::INET6
        } else {
            AddressFamily::INET
        };
        let socket = socket_with(
            domain,
            SocketType::RAW,
            SocketFlags::CLOEXEC,
            Some(ipproto::RAW),
        )
        .ok()?;
        // Dropped for good when missing: each miss would ask the kernel to load a module.
        let seen: Vec<_> = names
            .iter()
            .filter_map(|&name| Some((name, read(&socket, v6, name).ok()?)))
            .collect();
        (!seen.is_empty()).then_some(Self {
            socket,
            v6,
            family: if v6 {
                super::Family::V6
            } else {
                super::Family::V4
            },
            seen,
        })
    }

    /// Whether a table differs from the last call. A rewrite that drops our rules changes the size.
    /// One that happens to keep it waits for the caller's slow check.
    pub fn changed(&mut self) -> bool {
        !self.moved().is_empty()
    }

    /// Entries of all tables at the last call of `changed`.
    pub fn entries(&self) -> u32 {
        self.seen.iter().map(|(_, (entries, _))| entries).sum()
    }

    pub(super) fn size(&self, table: &str) -> Option<(u32, u32)> {
        self.seen
            .iter()
            .find(|(name, _)| *name == table)
            .and_then(|(name, _)| read(&self.socket, self.v6, name).ok())
    }

    pub fn moved(&mut self) -> super::Dirty {
        let mut moved = super::Dirty::default();
        for (name, seen) in &mut self.seen {
            if let Ok(now) = read(&self.socket, self.v6, name)
                && now != *seen
            {
                *seen = now;
                moved |= super::Dirty::table(self.family, name);
            }
        }
        moved
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;

    #[test]
    fn rejects_overlong_table_names() -> io::Result<()> {
        let fd = OwnedFd::from(std::fs::File::open("/dev/null")?);
        for len in [32, 33, 1024] {
            assert_eq!(
                read(&fd, false, &"x".repeat(len)).unwrap_err().kind(),
                io::ErrorKind::InvalidInput
            );
        }
        Ok(())
    }

    #[test]
    #[ignore = "needs root and legacy iptables"]
    fn notices_a_rewrite() {
        for (v6, tool) in [(false, "iptables"), (true, "ip6tables")] {
            let run = |arg: &str| {
                let done = Command::new(tool)
                    .args(["-w", "-t", "nat", arg, "er-test"])
                    .status();
                assert!(done.is_ok_and(|s| s.success()), "{tool} {arg}");
            };
            let mut tables = Tables::new(v6, &["nat"]).expect(tool);
            assert!(!tables.changed());
            run("-N");
            assert!(tables.changed(), "{tool}: added");
            assert!(!tables.changed());
            run("-X");
            assert!(tables.changed(), "{tool}: removed");
        }
    }
}
