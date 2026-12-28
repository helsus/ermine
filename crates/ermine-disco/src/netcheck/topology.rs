//! One collector task, one outstanding request and one result. No dump runs on RX.
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, SyncSender};
use std::time::Instant;

use ermine_core::rt;
use ermine_core::underlay::Family;
use ermine_net::netlink;
use ipnet::IpNet;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Context {
    pub tun: u32,
    pub pinned: [u32; 2],
    pub withhold: bool,
    pub underlay: u32,
}

#[derive(Debug)]
pub(super) struct Request {
    pub epoch: Arc<AtomicBool>,
    pub context: Context,
    pub at: Instant,
    pub port: u16,
    pub family: Family,
    pub candidates: Vec<IpAddr>,
}

#[derive(Debug)]
pub(super) struct Snapshot {
    pub local: Vec<SocketAddr>,
    pub nested: crate::paths::Nested,
    pub port_map: Result<crate::portmap::Underlay, &'static str>,
}

fn tunnels(
    raw: &netlink::Topology,
    tun: u32,
    selection: Option<&ermine_core::settings::Selection>,
) -> Vec<u32> {
    let mut tunnels: Vec<_> = raw
        .links
        .iter()
        .filter(|&&(index, flags, kind)| index != tun && super::is_vpn_link(flags, kind))
        .filter(|l| !netlink::is_clat(l.0, &raw.addresses))
        .map(|&(index, _, _)| index)
        .collect();
    // A VPN that is the underlay is not a tunnel in a tunnel: the selection's choice, or one kept
    // because nothing else leads out.
    if let Some(selection) = selection {
        let selected = selection.selected.as_ref().map(|s| s.ifindex);
        tunnels.retain(|i| Some(*i) != selected && !selection.vpn.contains(i));
        return tunnels;
    }
    let family = ermine_core::settings::underlay_family();
    let ways = || {
        raw.routes.iter().filter(|r| {
            r.is_unicast()
                && r.prefix.prefix_len() == 0
                && family.allows(r.prefix.addr().is_ipv6())
                && r.oif != 0
                && r.oif != tun
                && matches!(r.table, super::MAIN_TABLE | super::DEFAULT_TABLE)
        })
    };
    if ways().all(|r| tunnels.contains(&r.oif)) {
        let sole: Vec<u32> = ways().map(|r| r.oif).collect();
        tunnels.retain(|i| !sole.contains(i));
    }
    tunnels
}

impl Snapshot {
    fn build(raw: netlink::Topology, request: &Request) -> Self {
        let context = request.context;
        let live: Vec<(u32, IpNet)> = raw
            .addresses
            .iter()
            .copied()
            // A deprecated address is on its way out: no peer should learn it.
            .filter(|(_, net)| !raw.deprecated.contains(&net.addr()))
            .filter(|(index, _)| {
                raw.links
                    .iter()
                    .find(|l| l.0 == *index)
                    .is_none_or(|l| l.1 & super::LIVE_LINK == super::LIVE_LINK)
            })
            .filter(|(index, net)| {
                ermine_core::settings::endpoint_allowed(*index, net.addr().is_ipv6())
            })
            .collect();
        let selection = ermine_core::settings::underlay_selection();
        let tunnels = tunnels(&raw, context.tun, selection.as_ref());
        let local = super::local_endpoints(
            &live,
            &tunnels,
            context.tun,
            request.port,
            request.family,
            context.withhold,
        );
        let prefixes: Vec<IpNet> = super::nested_prefixes(
            &raw.addresses,
            raw.routes.into_iter(),
            &tunnels,
            context.tun,
            context.pinned,
        );
        // The kernel has no route for our sockets. A link-local address does not count: it was
        // asked without its interface.
        let scoped = |ip: &IpAddr| matches!(ip, IpAddr::V6(v6) if v6.is_unicast_link_local());
        let mut unroutable: Vec<IpAddr> = raw
            .lookups
            .iter()
            .filter(|(ip, oif)| *oif == netlink::NO_ROUTE && !scoped(ip))
            .map(|(ip, _)| ip.to_canonical())
            .collect();
        // Anything not in the sorted, deduplicated candidates falls back to the prefixes.
        let mut exact: Vec<(IpAddr, bool)> = raw
            .lookups
            .into_iter()
            .map(|(ip, oif)| (ip.to_canonical(), oif != 0 && tunnels.contains(&oif)))
            .collect();
        if !exact.is_sorted_by(|a, b| a.0 < b.0) {
            exact.clear();
            unroutable.clear();
        }
        let mut own: Vec<SocketAddr> = raw
            .addresses
            .iter()
            .map(|(_, net)| crate::paths::canonical(SocketAddr::new(net.addr(), request.port)))
            .collect();
        own.sort_unstable();
        own.dedup();
        let nested = crate::paths::Nested {
            exact,
            prefixes,
            own,
            unknown: false,
            unroutable,
        };
        let port_map = {
            let mut tunnels = tunnels;
            tunnels.push(context.tun);
            crate::portmap::classify(raw.gateway, &live, &tunnels)
        };
        Self {
            local,
            nested,
            port_map,
        }
    }
}

type Reply = (Request, io::Result<Snapshot>);

#[derive(Debug)]
pub(super) struct Worker {
    requests: rt::Sender<Request>,
    results: mpsc::Receiver<Reply>,
    active: Option<Arc<AtomicBool>>,
    // Declared last: joined once the collector saw the sender go.
    #[cfg(test)]
    runtime: Option<rt::Handle>,
}

pub(super) struct Collector {
    requests: rt::Receiver<Request>,
    results: SyncSender<Reply>,
}

pub(super) fn channel() -> (Worker, Collector) {
    let (requests, input) = rt::channel(1);
    let (output, results) = mpsc::sync_channel(1);
    let worker = Worker {
        requests,
        results,
        active: None,
        #[cfg(test)]
        runtime: None,
    };
    let collector = Collector {
        requests: input,
        results: output,
    };
    (worker, collector)
}

impl Worker {
    pub(super) fn request(&mut self, request: Request) -> bool {
        let active = Arc::clone(&request.epoch);
        let queued = self.requests.try_send(request).is_ok();
        if queued {
            self.active = Some(active);
        }
        queued
    }
    pub(super) fn take(&self) -> Result<Option<Reply>, mpsc::TryRecvError> {
        match self.results.try_recv() {
            Ok(reply) => Ok(Some(reply)),
            Err(mpsc::TryRecvError::Empty) => Ok(None),
            Err(error) => Err(error),
        }
    }
    pub(super) fn retire(&self) {
        self.requests.wake();
    }
}

impl Drop for Worker {
    fn drop(&mut self) {
        if let Some(active) = &self.active {
            active.store(true, Ordering::Relaxed);
        }
    }
}

async fn retired(epoch: &AtomicBool, wakes: &mut rt::Receiver<Request>) {
    while !epoch.load(Ordering::Relaxed) {
        wakes.woken().await;
    }
}

impl Collector {
    pub(super) async fn run<F>(mut self, mut collect: impl FnMut(Arc<AtomicBool>, Vec<IpAddr>) -> F)
    where
        F: Future<Output = io::Result<netlink::Topology>>,
    {
        while let Some(mut request) = self.requests.recv().await {
            let candidates = std::mem::take(&mut request.candidates);
            let raw = tokio::select! {
                biased;
                () = retired(&request.epoch, &mut self.requests) => {
                    Err(io::ErrorKind::Interrupted.into())
                }
                raw = collect(Arc::clone(&request.epoch), candidates) => raw,
            };
            tokio::task::yield_now().await;
            let result = raw.map(|raw| Snapshot::build(raw, &request));
            if self.results.try_send((request, result)).is_err() {
                break;
            }
        }
    }
}

// Another copy of the descriptor would keep the socket open for the helper.
struct Closing(tokio::net::UnixStream);
impl Drop for Closing {
    fn drop(&mut self) {
        let _ = rustix::net::shutdown(&self.0, rustix::net::Shutdown::Both);
    }
}

/// The topology from the network helper; dropping the future cancels the helper's collection.
pub(super) async fn fetch(
    cancel: Arc<AtomicBool>,
    candidates: Vec<IpAddr>,
) -> io::Result<netlink::Topology> {
    use ermine_core::helper;
    if !helper::remote() {
        return netlink::topology(&cancel, &candidates);
    }
    let request = netlink::topology_request(&candidates)?;
    let stream = helper::connect(helper::TOPOLOGY)?;
    stream.set_nonblocking(true)?;
    let mut stream = Closing(tokio::net::UnixStream::from_std(stream)?);
    let stream = &mut stream.0;
    stream.write_all(&request).await?;
    let mut len = [0; 4];
    stream.read_exact(&mut len).await?;
    let len = u32::from_le_bytes(len) as usize;
    if len > helper::MAX_FRAME {
        return Err(ermine_core::small::invalid("oversized topology response"));
    }
    let mut body = vec![0; len];
    stream.read_exact(&mut body).await?;
    netlink::topology_reply(&body)
}

#[cfg(test)]
impl Worker {
    pub(super) fn spawn(
        mut collect: impl FnMut(&AtomicBool, &[IpAddr]) -> io::Result<netlink::Topology>
        + Send
        + 'static,
    ) -> io::Result<Self> {
        let (mut worker, collector) = channel();
        let runtime = rt::spawn_thread("er-test-collect", 128 * 1024, move |_| {
            collector
                .run(move |cancel, candidates| std::future::ready(collect(&cancel, &candidates)))
        })?;
        worker.runtime = Some(runtime);
        Ok(worker)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    type Result = std::result::Result<(), Box<dyn std::error::Error>>;

    #[test]
    fn closed_collector_does_not_poison_replacement_epoch() -> Result {
        use super::super::Driver;
        use ermine_control::Reporter;
        let mut driver = Driver::new(Arc::new(Reporter::default()), 7, Family::Dual, Vec::new());
        let (monitor, _events) = std::os::unix::net::UnixDatagram::pair()?;
        driver.monitor = Some(super::super::Monitor::new(monitor.into()));
        let context = Context {
            tun: 4,
            pinned: [0; 2],
            withhold: true,
            underlay: 0,
        };
        let epoch = Arc::clone(&driver.epoch);
        let (worker, collector) = channel();
        drop(collector);
        driver.worker = worker;
        driver.collect(context, Instant::now());
        assert!(!driver.pending);
        assert!(epoch.load(Ordering::Relaxed));
        assert!(!driver.epoch.load(Ordering::Relaxed));
        assert!(!Arc::ptr_eq(&epoch, &driver.epoch));
        Ok(())
    }

    #[test]
    fn lookups_mark_candidates_a_vpn_link_carries() -> Result {
        let lookups: Vec<(IpAddr, u32)> = vec![
            ("192.168.1.9".parse()?, 2),
            ("198.51.100.7".parse()?, 5),
            ("203.0.113.1".parse()?, 0),
        ];
        let address = "192.168.1.2/24".parse()?;
        let topology = |lookups| netlink::Topology {
            addresses: vec![(2, address)],
            links: vec![(2, 0, 1), (5, 0x10, 0xfffe)],
            lookups,
            ..Default::default()
        };
        let mut swapped = lookups.clone();
        swapped.swap(0, 1);
        let (raw, unsorted) = (topology(lookups), topology(swapped));
        let mut request = request(&Arc::default());
        request.context.withhold = false;
        let nested = Snapshot::build(raw, &request).nested;
        assert!(nested.contains("198.51.100.7".parse()?));
        assert!(!nested.contains("192.168.1.9".parse()?));
        assert!(!nested.contains("203.0.113.1".parse()?));
        assert_eq!(Snapshot::build(unsorted, &request).nested.exact, []);
        Ok(())
    }

    #[test]
    fn a_vpn_that_is_the_only_way_out_is_the_underlay() -> Result {
        let default = |oif| netlink::RouteEntry {
            source: None,
            prefix: "0.0.0.0/0".parse().unwrap_or_default(),
            table: super::super::MAIN_TABLE,
            rtn: 1,
            oif,
            metric: 0,
        };
        let topology = |routes| netlink::Topology {
            addresses: vec![(2, "192.168.1.2/24".parse().unwrap_or_default())],
            links: vec![(2, 0, 1), (5, 0x10, 0xfffe)],
            routes,
            lookups: vec![("198.51.100.7".parse().unwrap_or(IpAddr::from([0; 4])), 5)],
            ..Default::default()
        };
        let request = request(&Arc::new(AtomicBool::new(false)));
        let peer: IpAddr = "198.51.100.7".parse()?;
        let only = Snapshot::build(topology(vec![default(5)]), &request).nested;
        assert!(!only.contains(peer));
        assert!(only.is_own("192.168.1.2:7".parse()?));
        let both = Snapshot::build(topology(vec![default(5), default(2)]), &request).nested;
        assert!(both.contains(peer));
        let mut clat = topology(vec![default(5), default(2)]);
        clat.addresses.push((5, "192.0.0.1/32".parse()?));
        assert!(!Snapshot::build(clat, &request).nested.contains(peer));
        Ok(())
    }

    #[test]
    fn a_vpn_that_is_one_family_s_only_way_out_stays_a_tunnel() -> Result {
        let default = |prefix: &str, oif| netlink::RouteEntry {
            source: None,
            prefix: prefix.parse().unwrap_or_default(),
            table: super::super::MAIN_TABLE,
            rtn: 1,
            oif,
            metric: 1000,
        };
        let (lan, v6): (IpAddr, IpAddr) = ("192.168.77.44".parse()?, "2001:db8:7::1".parse()?);
        let raw = netlink::Topology {
            addresses: vec![
                (3, "9.9.9.86/32".parse()?),
                (5, "172.20.12.3/32".parse()?),
                (5, "fd00:52::1/128".parse()?),
                (6, "172.16.81.1/24".parse()?),
            ],
            links: vec![(3, 0x10d1, 512), (5, 0x10d1, 0xfffe), (6, 0xd1, 0xfffe)],
            routes: vec![
                default("0.0.0.0/0", 3),
                default("::/0", 5),
                default("::/0", 6),
                default("192.168.77.0/24", 6),
            ],
            lookups: vec![
                (lan, 6),
                (v6, netlink::NO_ROUTE),
                ("2001:db8:8::1".parse()?, 0),
                ("fe80::1".parse()?, netlink::NO_ROUTE),
            ],
            ..Default::default()
        };
        let chose = |ifindex, vpn: &[u32]| ermine_core::settings::Selection {
            selected: (ifindex != 0).then(|| ermine_core::settings::Selected {
                ifindex,
                name: String::new(),
                position: 0,
                usable: true,
                v4: true,
                v6: false,
            }),
            vpn: vpn.to_vec(),
            ..Default::default()
        };
        assert_eq!(tunnels(&raw, 4, Some(&chose(3, &[]))), [5, 6]);
        assert_eq!(tunnels(&raw, 4, Some(&chose(0, &[]))), [5, 6]);
        assert_eq!(tunnels(&raw, 4, Some(&chose(5, &[]))), [6]);
        assert_eq!(tunnels(&raw, 4, Some(&chose(0, &[5, 6]))), [0_u32; 0]);
        let snapshot = Snapshot::build(raw, &request(&Arc::new(AtomicBool::new(false))));
        assert_eq!(snapshot.local, ["9.9.9.86:7".parse()?]);
        assert!(snapshot.nested.tunnelled(lan));
        assert!(snapshot.nested.unroutable(v6));
        assert!(!snapshot.nested.unroutable("fe80::1".parse()?));
        assert!(!snapshot.nested.unroutable("2001:db8:8::1".parse()?));
        assert!(!snapshot.nested.unroutable(lan));
        Ok(())
    }

    #[test]
    fn links_down_and_deprecated_addresses_give_no_endpoints() -> Result {
        let raw = netlink::Topology {
            deprecated: vec!["2a00:1450::9".parse()?],
            addresses: vec![
                (2, "192.168.77.40/24".parse()?),
                (3, "10.1.30.1/24".parse()?),
                (9, "10.9.0.1/32".parse()?),
                (7, "10.7.0.1/24".parse()?),
                (2, "2a00:1450::8/64".parse()?),
                (2, "2a00:1450::9/64".parse()?),
            ],
            links: vec![(2, 0x41, 1), (3, 0x1002, 1), (9, 0x1091, 0xfffe)],
            ..Default::default()
        };
        let mut request = request(&Arc::default());
        request.context.withhold = false;
        assert_eq!(
            Snapshot::build(raw, &request).local,
            [
                "192.168.77.40:7".parse()?,
                "10.7.0.1:7".parse()?,
                "[2a00:1450::8]:7".parse()?
            ]
        );
        Ok(())
    }

    fn request(epoch: &Arc<AtomicBool>) -> Request {
        Request {
            epoch: Arc::clone(epoch),
            context: Context {
                tun: 4,
                pinned: [0; 2],
                withhold: true,
                underlay: 0,
            },
            at: Instant::now(),
            port: 7,
            family: Family::Dual,
            candidates: Vec::new(),
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_retired_epoch_drops_the_collection_and_frees_the_collector() -> Result {
        let (mut worker, collector) = channel();
        let mut calls = 0;
        let task = tokio::spawn(collector.run(move |_, _| {
            calls += 1;
            let first = calls == 1;
            async move {
                if first {
                    std::future::pending::<()>().await;
                }
                Ok(netlink::Topology::default())
            }
        }));
        let old = Arc::new(AtomicBool::new(false));
        assert!(worker.request(request(&old)));
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert!(matches!(worker.take(), Ok(None)));
        old.store(true, Ordering::Relaxed);
        worker.retire();
        tokio::time::sleep(Duration::from_millis(1)).await;
        let (answered, result) = worker.take()?.ok_or("no reply")?;
        assert!(Arc::ptr_eq(&answered.epoch, &old));
        assert!(result.is_err_and(|e| e.kind() == io::ErrorKind::Interrupted));
        let new = Arc::new(AtomicBool::new(false));
        assert!(worker.request(request(&new)));
        tokio::time::sleep(Duration::from_millis(1)).await;
        let (answered, result) = worker.take()?.ok_or("no reply")?;
        assert!(Arc::ptr_eq(&answered.epoch, &new) && result.is_ok());
        drop(worker);
        task.await?;
        Ok(())
    }

    fn helper(domain: u8) -> io::Result<std::os::unix::net::UnixStream> {
        use ermine_core::{helper, wire};
        if domain != helper::TOPOLOGY {
            return Err(io::Error::other("another domain"));
        }
        let (ours, mut theirs) = std::os::unix::net::UnixStream::pair()?;
        std::thread::spawn(move || -> io::Result<()> {
            let (oif, candidates): (u32, Vec<IpAddr>) = wire::decode(&helper::read(&mut theirs)?)?;
            let reply = if candidates.is_empty() {
                Err("refused".to_owned())
            } else {
                Ok(netlink::Topology {
                    lookups: candidates.into_iter().map(|ip| (ip, oif + 7)).collect(),
                    ..netlink::Topology::default()
                })
            };
            helper::write(&mut theirs, &wire::encode(&reply))
        });
        Ok(ours)
    }

    #[tokio::test]
    async fn a_dropped_fetch_ends_the_reply_of_the_helper() -> Result {
        static COPY: std::sync::Mutex<Option<std::os::unix::net::UnixStream>> =
            std::sync::Mutex::new(None);
        static WROTE: std::sync::Mutex<Option<bool>> = std::sync::Mutex::new(None);
        if ermine_core::testing::rerun_in_child(
            "netcheck::topology::tests::a_dropped_fetch_ends_the_reply_of_the_helper",
            "ERMINE_FETCH_DROP_CHILD",
        )? {
            return Ok(());
        }
        ermine_core::helper::install(|_| {
            let (ours, mut theirs) = std::os::unix::net::UnixStream::pair()?;
            *COPY.lock().unwrap() = Some(ours.try_clone()?);
            std::thread::spawn(move || {
                let _ = ermine_core::helper::read(&mut theirs);
                let wrote = std::io::Write::write_all(&mut theirs, &vec![0xff; 4 << 20]);
                *WROTE.lock().unwrap() = Some(wrote.is_ok());
            });
            Ok(ours)
        })?;
        let candidates = vec!["192.0.2.1".parse()?];
        let fetched = fetch(Arc::new(AtomicBool::new(false)), candidates);
        let _ = tokio::time::timeout(Duration::from_millis(500), fetched).await;
        for _ in 0..100 {
            if let Some(wrote) = *WROTE.lock().unwrap() {
                assert!(!wrote);
                return Ok(());
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        Err("the helper still writes".into())
    }

    // A helper is installed for the whole process, so a child runs this.
    #[tokio::test]
    async fn fetch_asks_the_helper_and_takes_its_reply() -> Result {
        if ermine_core::testing::rerun_in_child(
            "netcheck::topology::tests::fetch_asks_the_helper_and_takes_its_reply",
            "ERMINE_FETCH_CHILD",
        )? {
            return Ok(());
        }
        ermine_core::helper::install(helper)?;
        let live = || Arc::new(AtomicBool::new(false));
        let candidates: Vec<IpAddr> = vec!["192.0.2.1".parse()?, "2001:db8::1".parse()?];
        let topology = fetch(live(), candidates.clone()).await?;
        assert_eq!(topology.lookups, [(candidates[0], 7), (candidates[1], 7)]);
        let refused = fetch(live(), Vec::new()).await;
        assert!(refused.is_err_and(|e| e.to_string() == "refused"));
        Ok(())
    }

    #[test]
    fn dropping_worker_cancels_and_joins_collection() -> Result {
        let (entered_tx, entered_rx) = mpsc::sync_channel(1);
        let exited = Arc::new(AtomicBool::new(false));
        let done = Arc::clone(&exited);
        let mut worker = Worker::spawn(move |cancel, _| {
            let _ = entered_tx.send(());
            while !cancel.load(Ordering::Relaxed) {
                std::thread::yield_now();
            }
            done.store(true, Ordering::Relaxed);
            Err(io::ErrorKind::Interrupted.into())
        })?;
        assert!(worker.request(request(&Arc::default())));
        entered_rx.recv_timeout(Duration::from_secs(5))?;
        drop(worker);
        assert!(exited.load(Ordering::Relaxed));
        Ok(())
    }
}
