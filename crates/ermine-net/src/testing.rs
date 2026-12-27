use crate::firewall::{Backend, Desired, Dirty};
use crate::netlink::{Op, RouteEntry};
use ipnet::IpNet;
use std::io;
use std::net::IpAddr;
use std::os::fd::OwnedFd;

pub(crate) struct FakeBackend<A, P, R> {
    pub name: &'static str,
    pub apply: A,
    pub present: P,
    pub repair: R,
}
impl<A, P, R> Backend for FakeBackend<A, P, R>
where
    A: FnMut() -> io::Result<()>,
    P: FnMut() -> io::Result<bool>,
    R: FnMut(Dirty) -> io::Result<Option<Dirty>>,
{
    fn name(&self) -> &'static str {
        self.name
    }
    fn apply(&mut self, _: &Desired, _: &OwnedFd) -> io::Result<()> {
        (self.apply)()
    }
    fn present(&mut self, _: &Desired) -> io::Result<bool> {
        (self.present)()
    }
    fn repair(&mut self, _: &Desired, dirty: Dirty, _: &OwnedFd) -> io::Result<Option<Dirty>> {
        (self.repair)(dirty)
    }
    fn remove(&mut self, _: &Desired) -> io::Result<()> {
        Ok(())
    }
}

pub(crate) fn net(text: &str) -> IpNet {
    text.parse().unwrap()
}
pub(crate) fn ip(text: &str) -> IpAddr {
    text.parse().unwrap()
}
pub(crate) fn entry(prefix: &str, table: u32, oif: u32, metric: u32) -> RouteEntry {
    RouteEntry {
        source: None,
        prefix: net(prefix),
        table,
        rtn: 1,
        oif,
        metric,
    }
}
pub(crate) fn encoded(op: Op, seq: u32) -> Vec<u8> {
    let mut out = Vec::new();
    op.encode(seq, &mut out);
    out
}
pub(crate) fn add_address(prefix: IpNet, ifindex: u32) -> Op {
    Op::AddAddress { prefix, ifindex }
}
pub(crate) fn del_address(prefix: IpNet, ifindex: u32) -> Op {
    Op::DelAddress { prefix, ifindex }
}
pub(crate) fn replace_route(prefix: IpNet, ifindex: u32) -> Op {
    Op::RouteReplace { prefix, ifindex }
}
pub(crate) fn del_route(prefix: IpNet, ifindex: u32) -> Op {
    Op::RouteDelete { prefix, ifindex }
}
pub(crate) fn replace_table(prefix: IpNet, ifindex: u32, table: u32) -> Op {
    Op::RouteReplaceTable {
        prefix,
        ifindex,
        table,
    }
}
pub(crate) fn del_table(prefix: IpNet, ifindex: u32, table: u32) -> Op {
    Op::RouteDeleteTable {
        prefix,
        ifindex,
        table,
    }
}

pub(crate) const PROBE: (u32, u32) = (0x0fff_faaa, 4096);

/// As on a host with a manager, for the rest of this process.
pub(crate) fn manage() {
    crate::manager::set(crate::manager::Manager {
        name: "ndm",
        chains: "_NDM_",
        zones: "_NDM_SL_FORWARD",
        probe: PROBE,
        exit_lan: (96, 97),
        rewrites: || None,
    });
}
