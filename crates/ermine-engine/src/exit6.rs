//! IPv6 through an exit node that may have none. Every exit offers `::/0`, and one without IPv6
//! may refuse, reset or drop it, so only a reply from the internet proves it. While none comes,
//! new connections are refused here at once, and copies of a few go to the exit to find out.
use std::net::IpAddr;
use std::time::{Duration, Instant};

use super::table::Table;
use super::{Engine, NodePublicKey, Packet};
use ermine_io::packet::LATER_FRAGMENT;
use ermine_io::tun::{exit_nat, refuse};
use ermine_wg::Clock;

// How long a network has to answer, from when the exit is heard after the attempt.
const SILENCE: Duration = Duration::from_secs(3);
// Older silence says nothing about the exit now.
const DOUBT: Duration = Duration::from_mins(1);
// Between two trials. If many ran at once, a few dead networks would take them all.
const SHARED_TRIAL: Duration = Duration::from_millis(50);
// Between the trials of one silent network: at first, and at most.
const TRIAL: Duration = Duration::from_secs(1);
const TRIAL_MAX: Duration = Duration::from_mins(1);
// UDP and pings often go to hosts that never answer, so they wait on their own.
const OTHER_TRIAL: Duration = Duration::from_secs(10);
const SILENT: usize = 128;
// After this, a silent network counts again: the silence may have been the exit's.
const SILENT_FOR: Duration = Duration::from_hours(1);
const GOOD: usize = 8;
// Between two closings in the log, each with its opening: a scan of dead networks causes many.
const LOG_EVERY: Duration = Duration::from_mins(10);
// Those that a closed exit gets in the 3 s of `SILENCE`: each second 20 that all share, and one
// for each good network.
const ASKED: usize = 3 * (GOOD + 20);

type Net = [u8; 6];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Gate {
    Pass,
    Refuse,
    /// Refuse it, but also send it to the exit.
    Trial,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum State {
    #[default]
    Unjudged,
    Works,
    Closed,
}

#[derive(Debug)]
struct Doubt {
    net: Net,
    at: Instant,
    heard: Option<Instant>,
}

// A network that may be dead itself: it must not close the exit again, or use up the trials.
#[derive(Debug)]
struct Silent {
    net: Net,
    at: Instant,
    wait: Duration,
}

// A network that answered. Dead ones may close a working exit, but this one still passes for a
// moment while the exit is closed, and then has trials of its own.
#[derive(Debug)]
struct Good {
    net: Net,
    // When, and whether the moment is over. TCP last: the rest often has no answer, and takes
    // nothing from it.
    tries: [Option<(Instant, bool)>; 2],
}

#[derive(Debug, Default)]
pub(super) struct Exit6 {
    state: State,
    // Networks without a reply while open: one closes an unjudged exit, two one that worked.
    doubts: [Option<Doubt>; 2],
    // Last tried at the end.
    silent: Vec<Silent>,
    // Last answered at the end.
    good: Vec<Good>,
    // The replies that would accept the last unanswered connections, and whether each is a trial.
    asked: Vec<(Packet, bool)>,
    next: Option<Instant>,
    next_other: Option<Instant>,
    logged: Option<Instant>,
    // The last closing was not logged.
    quiet: bool,
}

impl Exit6 {
    pub(super) fn closed(&self) -> bool {
        self.state == State::Closed
    }

    fn out(&mut self, packet: &Packet, net: Net, now: Instant, state: (bool, Duration)) -> Gate {
        let gate = self.gate(packet.proto == 6, net, now, state);
        if packet.proto == 6 && gate != Gate::Refuse {
            let reply = reply(packet);
            self.asked.retain(|(asked, _)| *asked != reply);
            keep_last(&mut self.asked, (reply, gate == Gate::Trial), ASKED);
        }
        gate
    }

    // `live`: there is a session, so the packet leaves now. `contact`: since the exit was heard.
    fn gate(
        &mut self,
        tcp: bool,
        net: Net,
        now: Instant,
        (live, contact): (bool, Duration),
    ) -> Gate {
        let since = |at| now.saturating_duration_since(at);
        // The oldest first: this runs for each packet while closed.
        if (self.silent.first()).is_some_and(|s| since(s.at) >= SILENT_FOR) {
            self.silent.retain(|s| since(s.at) < SILENT_FOR);
        }
        if live && !self.closed() {
            self.judge(net, now, contact);
        }
        if !self.closed() {
            return Gate::Pass;
        }
        if let Some(good) = self.good.iter_mut().find(|good| good.net == net) {
            let last = &mut good.tries[usize::from(tcp)];
            let &mut (at, spent) = last.get_or_insert((now, false));
            if since(at) < TRIAL {
                return if spent { Gate::Refuse } else { Gate::Pass };
            }
            *last = Some((now, true));
            if tcp {
                self.note_silent(net, now, TRIAL);
            }
            return Gate::Trial;
        }
        let due = |at: Option<Instant>| at.is_none_or(|at| now >= at);
        if !tcp {
            if !due(self.next_other) {
                return Gate::Refuse;
            }
            self.next_other = Some(now + OTHER_TRIAL);
            return Gate::Trial;
        }
        let known = self.silent.iter().find(|s| s.net == net);
        if !due(self.next) || known.is_some_and(|s| since(s.at) < s.wait) {
            return Gate::Refuse;
        }
        // Not later if the exit was not heard since the last one: it is away.
        let wait = known.map_or(TRIAL, |silent| {
            let times = if contact < since(silent.at) { 2 } else { 1 };
            (silent.wait * times).clamp(TRIAL, TRIAL_MAX)
        });
        self.next = Some(now + SHARED_TRIAL);
        self.note_silent(net, now, wait);
        Gate::Trial
    }

    // Judges the exit by a connection to `net` that goes through it while open and in session.
    fn judge(&mut self, net: Net, now: Instant, contact: Duration) {
        let since = |at| now.saturating_duration_since(at);
        let mut quiet = 0;
        for slot in &mut self.doubts {
            slot.take_if(|doubt| since(doubt.at) >= DOUBT);
            let Some(doubt) = slot else { continue };
            // An exit that is away answers nothing.
            if doubt.heard.is_none() && contact < since(doubt.at) {
                doubt.heard = now.checked_sub(contact);
            }
            quiet += usize::from(doubt.heard.is_some_and(|at| since(at) >= SILENCE));
        }
        if quiet > usize::from(self.state == State::Works) {
            self.state = State::Closed;
            self.quiet = self.logged.is_some_and(|at| since(at) < LOG_EVERY);
            if !self.quiet {
                self.logged = Some(now);
            }
            // Answers other than TCP may have come while open, when nothing looked at them.
            for good in &mut self.good {
                good.tries[0] = None;
                good.tries[1].take_if(|(_, spent)| !*spent);
            }
            for doubt in std::mem::take(&mut self.doubts).into_iter().flatten() {
                if let Some(good) = self.good.iter_mut().find(|good| good.net == doubt.net) {
                    good.tries[1] = Some((doubt.at, true));
                }
                self.note_silent(doubt.net, doubt.at, Duration::ZERO);
            }
            return;
        }
        if self.silent.iter().any(|s| s.net == net)
            || self.doubts.iter().flatten().any(|d| d.net == net)
        {
            return;
        }
        if let Some(free) = self.doubts.iter_mut().find(|slot| slot.is_none()) {
            *free = Some(Doubt {
                net,
                at: now,
                heard: None,
            });
        }
    }

    fn note_silent(&mut self, net: Net, at: Instant, wait: Duration) {
        self.silent.retain(|s| s.net != net);
        keep_last(&mut self.silent, Silent { net, at, wait }, SILENT);
    }

    // Whether a packet from the internet tells nothing new.
    #[inline]
    fn settled(&self, packet: &Packet, bytes: &[u8]) -> bool {
        self.state == State::Works
            && matches!(self.doubts, [None, None])
            && (packet.proto != 6 || !refuse::accepts(bytes))
    }

    // A reply from `net`. True if it accepts a trial connection.
    fn works(&mut self, net: Net, packet: &Packet, accepts: bool) -> bool {
        // It may be a repeat to an exit that drops all we send, so the same networks may close it.
        if self.closed() && packet.proto != 6 {
            self.silent.clear();
        }
        self.state = State::Works;
        self.doubts = [None, None];
        self.silent.retain(|s| s.net != net);
        self.good.retain(|good| good.net != net);
        let tries = [None; 2];
        keep_last(&mut self.good, Good { net, tries }, GOOD);
        let asked = self.asked.iter().position(|(asked, _)| asked == packet);
        asked.is_some_and(|i| self.asked.remove(i).1) && accepts
    }
}

fn keep_last<T>(list: &mut Vec<T>, item: T, most: usize) {
    if list.len() >= most {
        list.remove(0);
    }
    list.push(item);
}

fn reply(syn: &Packet) -> Packet {
    Packet {
        tcp_initial_syn: false,
        ..syn.reverse()
    }
}

// The network of an internet host. None for NAT64 and private ranges, which are never refused.
fn global(ip: &IpAddr) -> Option<Net> {
    match ip {
        IpAddr::V6(ip) if ip.octets()[0] & 0xe0 == 0x20 => ip.octets().first_chunk().copied(),
        _ => None,
    }
}

// Whether to refuse this packet: not one of an open connection, an answer or an ICMP error. UDP
// doesn't tell, so a quiet flow may be refused. One that gets replies keeps the exit open.
fn starts(packet: &Packet) -> bool {
    match packet.proto {
        6 => packet.tcp_initial_syn,
        58 => packet.echo == Some(true),
        proto => proto != LATER_FRAGMENT,
    }
}

fn internet(ownership: &Table, ip: &IpAddr) -> Option<Net> {
    global(ip).filter(|_| ownership.by_default(ip))
}

impl Engine {
    /// For a packet from `device` that goes to peer `key`.
    #[inline]
    pub(super) fn gate6(
        &mut self,
        device: u8,
        key: &NodePublicKey,
        packet: &Packet,
        now: Instant,
        clock: Clock,
    ) -> Gate {
        if packet.dst.is_ipv4() || !starts(packet) {
            return Gate::Pass;
        }
        (self.start6(device, key, packet, now, clock)).unwrap_or(Gate::Pass)
    }

    // The state of the exit that `key` is for `device`.
    #[inline]
    pub(super) fn exit6_of(&mut self, device: u8, key: &NodePublicKey) -> Option<&mut Exit6> {
        match usize::from(device).checked_sub(1) {
            None => (self.exit_peer.as_ref() == Some(key)).then_some(&mut self.exit6),
            Some(i) => self.exits.get_mut(i).map(|slot| &mut slot.exit6),
        }
    }

    #[inline(never)]
    fn start6(
        &mut self,
        device: u8,
        key: &NodePublicKey,
        packet: &Packet,
        now: Instant,
        clock: Clock,
    ) -> Option<Gate> {
        let was = self.exit6_of(device, key)?.closed();
        if !was && packet.proto != 6 {
            return None;
        }
        let net = internet(&self.ownership, &packet.dst)?;
        let peer = self.peers.get_mut(key)?;
        let live = peer.tunnel.transport_sender_ref_at(clock).is_some();
        let contact = peer.tunnel.time_since_contact(clock);
        let exit6 = self.exit6_of(device, key)?;
        let gate = exit6.out(packet, net, now, (live, contact));
        let quiet = exit6.quiet;
        if exit6.closed() != was {
            self.tell6(device, false);
            if !quiet {
                tracing::info!(
                    "exit node {}: no IPv6 replies through it; refusing IPv6 until one comes",
                    self.advertised(key)
                );
            }
        }
        Some(gate)
    }

    /// On an exit node with one address family, turns the kernel's error for a client's open
    /// connection of the other into a reset. The new length of `bytes`.
    #[inline]
    pub(super) fn reset_open(&self, bytes: &mut [u8]) -> Option<usize> {
        let (from, to) = refuse::unreachable(bytes)?;
        self.resets_open(from, to)
            .then(|| refuse::reset_open(bytes))
            .flatten()
    }

    // After a short outage of a family that works, the connection may go on.
    #[cold]
    fn resets_open(&self, from: IpAddr, to: IpAddr) -> bool {
        ermine_net::lans::default_forwards(&to)
            && self.addresses.iter().any(|own| own.addr() == from)
            && ermine_disco::netcheck::lacks(to)
    }

    /// Whether to refuse IPv6 that `--exit-node` takes off the WAN and no peer can carry.
    #[cold]
    pub(super) fn strays6(&self, device: u8, packet: &Packet) -> bool {
        device == 0
            && self.exit_node.is_some()
            && starts(packet)
            && internet(&self.ownership, &packet.dst).is_some()
    }

    /// Looks at a packet from peer `key` to `device`, which may prove the exit's IPv6. True if it
    /// accepts a trial connection, which was refused here long ago.
    #[inline]
    pub(super) fn answered6(
        &mut self,
        device: u8,
        key: &NodePublicKey,
        packet: &Packet,
        bytes: &[u8],
    ) -> bool {
        packet.src.is_ipv6()
            && (self.exit6_of(device, key)).is_some_and(|exit6| !exit6.settled(packet, bytes))
            && self.proves6(device, key, packet, bytes)
    }

    #[cold]
    fn proves6(&mut self, device: u8, key: &NodePublicKey, packet: &Packet, bytes: &[u8]) -> bool {
        // Exits without IPv6 send ICMP errors, and tailscaled's userspace ones resets.
        let answers = refuse::accepts(bytes) || refuse::rejects_from_afar(bytes);
        if packet.may_be_error() || refuse::resets(bytes) && !answers {
            return false;
        }
        let Some(net) = internet(&self.ownership, &packet.src) else {
            return false;
        };
        let Some(exit6) = self.exit6_of(device, key) else {
            return false;
        };
        let was = exit6.state;
        // A server repeats unanswered packets for minutes, a SYN+ACK too.
        let first = || exit6.asked.iter().any(|(asked, _)| asked == packet);
        if was == State::Closed && packet.proto == 6 && !(answers && first()) {
            return false;
        }
        let trial = exit6.works(net, packet, refuse::accepts(bytes));
        let quiet = exit6.quiet;
        if was != State::Works {
            self.tell6(device, true);
        }
        if was == State::Closed && !quiet {
            tracing::info!("exit node {}: IPv6 works", self.advertised(key));
        }
        trial
    }

    #[cold]
    fn tell6(&self, device: u8, works: bool) {
        let exit = usize::from(device).checked_sub(1);
        if let Some(slot) = exit.and_then(|i| self.exits.get(i)) {
            exit_nat::set_ipv6(slot.id, Some(works));
        }
    }

    fn advertised(&self, key: &NodePublicKey) -> String {
        (self.advertise.get(key)).map_or_else(|| "?".to_owned(), ToString::to_string)
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;

    const HEARD: (bool, Duration) = (true, Duration::ZERO);

    fn sent(proto: u8, dst: &str) -> Result<Packet, std::net::AddrParseError> {
        Ok(Packet {
            src: "fd7a:115c:a1e0::1".parse()?,
            dst: dst.parse()?,
            proto,
            src_port: 1000,
            dst_port: 443,
            echo: (proto == 58).then_some(true),
            tcp_initial_syn: proto == 6,
        })
    }
    fn try_at(
        exit: &mut Exit6,
        (proto, net): (u8, u16),
        now: Instant,
        state: (bool, Duration),
    ) -> Result<Gate, Box<dyn std::error::Error>> {
        let packet = sent(proto, &format!("2001:db8:{net:x}::1"))?;
        let net = global(&packet.dst).ok_or("global")?;
        Ok(exit.out(&packet, net, now, state))
    }
    fn accept(exit: &mut Exit6, net: u16) -> Result<bool, Box<dyn std::error::Error>> {
        let packet = reply(&sent(6, &format!("2001:db8:{net:x}::1"))?);
        let net = global(&packet.src).ok_or("global")?;
        Ok(exit.works(net, &packet, true))
    }
    fn in_state(state: State) -> Exit6 {
        Exit6 {
            state,
            ..Exit6::default()
        }
    }
    pub(in super::super) fn closed() -> Exit6 {
        in_state(State::Closed)
    }
    pub(in super::super) fn close(exit: &mut Exit6) {
        exit.state = State::Closed;
    }
    // No TCP trials for a while, however slow the machine is.
    pub(in super::super) fn hold(exit: &mut Exit6) {
        exit.next = Some(Instant::now() + DOUBT);
    }
    // An unjudged exit that the next connection closes.
    pub(in super::super) fn silent(since: Instant) -> Exit6 {
        let doubt = Doubt {
            net: [0; 6],
            at: since,
            heard: Some(since),
        };
        Exit6 {
            doubts: [Some(doubt), None],
            ..Exit6::default()
        }
    }
    fn tcp6(flags: u8) -> [u8; 60] {
        let mut bytes = [0; 60];
        (bytes[0], bytes[6], bytes[53]) = (0x60, 6, flags);
        bytes
    }

    #[test]
    fn an_exit_without_a_reply_closes_and_only_trials_go_on()
    -> Result<(), Box<dyn std::error::Error>> {
        let start = Instant::now();
        let at = |ms| start + Duration::from_millis(ms);
        let mut exit = Exit6::default();
        for ms in [0, 10, 3000] {
            assert_eq!(try_at(&mut exit, (6, 1), at(ms), HEARD)?, Gate::Pass);
        }
        assert_eq!(try_at(&mut exit, (6, 1), at(3010), HEARD)?, Gate::Trial);
        // A day of attempts, one a second: nothing passes, and trials settle at one a minute.
        let mut trials = Vec::new();
        for second in 4..86_400 {
            match try_at(&mut exit, (6, 1), at(second * 1000 + 10), HEARD)? {
                Gate::Trial => trials.push(second),
                Gate::Refuse => (),
                Gate::Pass => return Err(format!("passed after {second} s").into()),
            }
        }
        assert_eq!(trials[..7], [4, 6, 10, 18, 34, 66, 126]);
        assert!(trials[6..].windows(2).all(|w| w[1] - w[0] == 60));
        // Many networks: 20 trials a second in all.
        let mut trials = 0;
        for i in 0..100 {
            let now = at(90_000_000 + u64::from(i) * 10);
            trials += u32::from(try_at(&mut exit, (6, 100 + i), now, HEARD)? == Gate::Trial);
        }
        assert_eq!(trials, 20);
        Ok(())
    }

    #[test]
    fn udp_and_pings_have_trials_of_their_own() -> Result<(), Box<dyn std::error::Error>> {
        let start = Instant::now();
        let at = |s| start + Duration::from_secs(s);
        let mut exit = closed();
        let mut trials = 0;
        for second in 0..60 {
            let proto = if second % 2 == 0 { 17 } else { 58 };
            let gate = try_at(&mut exit, (proto, 1), at(second), HEARD)?;
            trials += u32::from(gate == Gate::Trial);
        }
        assert_eq!(trials, 6);
        // They take none from TCP, and their silence says nothing.
        for (proto, net, second) in [(6, 1, 60), (17, 1, 60), (6, 2, 61)] {
            let gate = try_at(&mut exit, (proto, net), at(second), HEARD)?;
            assert_eq!(gate, Gate::Trial, "{proto}, {net}");
        }
        Ok(())
    }

    #[test]
    fn a_working_exit_closes_only_after_two_silent_networks()
    -> Result<(), Box<dyn std::error::Error>> {
        let start = Instant::now();
        let at = |ms| start + Duration::from_millis(ms);
        let mut exit = in_state(State::Works);
        for second in 0..100 {
            let gate = try_at(&mut exit, (6, 1), at(second * 1000), HEARD)?;
            assert_eq!(gate, Gate::Pass);
        }
        for ms in [100_000, 100_100, 103_000] {
            assert_eq!(try_at(&mut exit, (6, 2), at(ms), HEARD)?, Gate::Pass);
        }
        assert_eq!(try_at(&mut exit, (6, 3), at(103_100), HEARD)?, Gate::Trial);
        assert!(exit.closed());
        Ok(())
    }

    #[test]
    fn old_silence_does_not_close() -> Result<(), Box<dyn std::error::Error>> {
        let start = Instant::now();
        let mut exit = in_state(State::Works);
        for (net, hour) in [(1, 0), (2, 1), (3, 5), (4, 6)] {
            for second in [0, 1, 3, 7] {
                let now = start + Duration::from_secs(hour * 3600 + second);
                let gate = try_at(&mut exit, (6, net), now, HEARD)?;
                assert_eq!(gate, Gate::Pass, "{net}, {second}");
            }
        }
        Ok(())
    }

    #[test]
    fn an_exit_that_is_away_is_not_judged() -> Result<(), Box<dyn std::error::Error>> {
        let start = Instant::now();
        let at = |s| start + Duration::from_secs(s);
        let mut exit = Exit6::default();
        // No session, then a session with an exit that is gone.
        for second in 0..60 {
            let state = (second > 30, Duration::from_secs(second + 1));
            let gate = try_at(&mut exit, (6, 1), at(second), state)?;
            assert_eq!(gate, Gate::Pass, "{second}");
        }
        // It is back: its first connections get their time.
        for second in [60, 61, 62] {
            let gate = try_at(&mut exit, (6, 1), at(second), HEARD)?;
            assert_eq!(gate, Gate::Pass, "{second}");
        }
        // Trials do not become rare meanwhile.
        exit = closed();
        for second in 100..110 {
            let state = (false, Duration::from_secs(second - 98));
            let gate = try_at(&mut exit, (6, 1), at(second), state)?;
            assert_eq!(gate, Gate::Trial, "{second}");
        }
        Ok(())
    }

    #[test]
    fn a_short_outage_does_not_close() -> Result<(), Box<dyn std::error::Error>> {
        let start = Instant::now();
        let mut exit = in_state(State::Works);
        // Nothing is heard between 0 and 4 s.
        for (net, ms) in [
            (1, 100),
            (2, 200),
            (1, 1100),
            (2, 1200),
            (1, 3100),
            (2, 3200),
            (3, 4020),
            (4, 4040),
            (3, 6900),
        ] {
            let contact = if ms < 4000 { ms } else { ms - 4000 };
            let state = (true, Duration::from_millis(contact));
            let gate = try_at(
                &mut exit,
                (6, net),
                start + Duration::from_millis(ms),
                state,
            )?;
            assert_eq!(gate, Gate::Pass, "{ms}");
        }
        Ok(())
    }

    #[test]
    fn a_quiet_exit_closes_after_its_keepalive() -> Result<(), Box<dyn std::error::Error>> {
        let start = Instant::now();
        let mut exit = Exit6::default();
        // It was heard 1 s before the first attempt, and then only at 10 s.
        for second in [0, 1, 3, 7, 15] {
            let contact = if second < 10 { second + 1 } else { second - 10 };
            let state = (true, Duration::from_secs(contact));
            let gate = try_at(
                &mut exit,
                (6, 1),
                start + Duration::from_secs(second),
                state,
            )?;
            assert_eq!(gate == Gate::Trial, second == 15, "{second}");
        }
        Ok(())
    }

    #[test]
    fn a_dead_network_leaves_the_trials_to_others() -> Result<(), Box<dyn std::error::Error>> {
        let start = Instant::now();
        let at = |ms| start + Duration::from_millis(ms);
        let mut exit = closed();
        for i in 0..200 {
            let net = if i % 2 == 0 { 1 } else { 2 };
            try_at(&mut exit, (6, net), at(i * 1300), HEARD)?;
        }
        assert_eq!(try_at(&mut exit, (6, 3), at(262_000), HEARD)?, Gate::Trial);
        assert!(accept(&mut exit, 3)?);
        // Both are known: their silence does not close it again.
        for i in 0..200 {
            let net = if i % 2 == 0 { 1 } else { 2 };
            let gate = try_at(&mut exit, (6, net), at(263_000 + i * 1300), HEARD)?;
            assert_eq!(gate, Gate::Pass);
        }
        // One that answered since counts again.
        accept(&mut exit, 1)?;
        for (net, ms) in [(1, 600_000), (4, 600_000), (1, 600_010)] {
            assert_eq!(try_at(&mut exit, (6, net), at(ms), HEARD)?, Gate::Pass);
        }
        assert_eq!(try_at(&mut exit, (6, 5), at(603_010), HEARD)?, Gate::Trial);
        Ok(())
    }

    // A day with dead networks and a good one; the last two are the ms between tries of each.
    fn day(
        mut exit: Exit6,
        (dead, dead_every, good_every): (u8, usize, usize),
    ) -> Result<(u32, u32), Box<dyn std::error::Error>> {
        let mut tries = Vec::new();
        for net in 0..=dead {
            let every = if net == 0 { good_every } else { dead_every };
            // The dead ones come first.
            let first = if net == 0 {
                every
            } else {
                usize::from(net) * 977
            };
            for ms in (u64::try_from(first)?..86_400_000).step_by(every) {
                // With the retransmits of an unanswered connection.
                tries.extend([0, 1000, 3000, 7000].map(|late| (ms + late, net, late)));
            }
        }
        tries.sort_unstable();
        let start = Instant::now();
        let (mut refused, mut closings) = (0, 0);
        let mut over = vec![false; usize::from(dead) + 1];
        for (ms, net, late) in tries {
            let over = &mut over[usize::from(net)];
            if late > 0 && *over {
                continue;
            }
            let was = exit.closed();
            let now = start + Duration::from_millis(ms);
            let gate = try_at(&mut exit, (6, net.into()), now, HEARD)?;
            closings += u32::from(!was && exit.closed());
            *over = net == 0 || gate != Gate::Pass;
            if net == 0 {
                refused += u32::from(gate != Gate::Pass);
                if gate != Gate::Refuse {
                    accept(&mut exit, 0)?;
                }
            }
        }
        Ok((refused, closings))
    }

    #[test]
    fn dead_networks_do_not_keep_a_good_exit_closed() -> Result<(), Box<dyn std::error::Error>> {
        for case in [
            (1, 2_300, 301_000),
            (2, 10_100, 607_000),
            (2, 60_000, 61_000),
            (2, 299_000, 60_000),
            (4, 30_700, 60_000),
            (20, 5_300, 301_000),
            (40, 60_000, 61_000),
        ] {
            for state in [State::Unjudged, State::Works] {
                let (refused, closings) = day(in_state(state), case)?;
                assert!(
                    refused <= 60 && closings <= 24 + 3 * u32::from(case.0),
                    "{case:?}: {refused}, {closings}"
                );
            }
        }
        Ok(())
    }

    #[test]
    fn a_scan_of_dead_networks_does_not_shut_out_a_good_one()
    -> Result<(), Box<dyn std::error::Error>> {
        let start = Instant::now();
        for every in [1000, 100] {
            let mut exit = in_state(State::Works);
            accept(&mut exit, 0)?;
            let mut closings = 0;
            for i in 0..3_600_000 / every {
                let now = start + Duration::from_millis(i * every);
                let was = exit.closed();
                // Each network is new for longer than it is remembered.
                let net = u16::try_from(i % 60_000)? + 1;
                try_at(&mut exit, (6, net), now, HEARD)?;
                closings += u32::from(!was && exit.closed());
                if i % (37_000 / every) == 0 {
                    let now = now + Duration::from_millis(1);
                    assert_eq!(try_at(&mut exit, (6, 0), now, HEARD)?, Gate::Pass, "{i}");
                    accept(&mut exit, 0)?;
                }
            }
            assert!(closings > 50, "{closings}");
        }
        Ok(())
    }

    #[test]
    fn a_good_network_that_fell_silent_is_tried_once_a_second()
    -> Result<(), Box<dyn std::error::Error>> {
        let start = Instant::now();
        let at = |ms| start + Duration::from_millis(ms);
        for proto in [6, 17] {
            let mut exit = in_state(State::Works);
            for net in 0..=8 {
                accept(&mut exit, net)?;
            }
            exit.state = State::Closed;
            for (net, ms, gate) in [
                (1, 0, Gate::Pass),
                (1, 900, Gate::Pass),
                (1, 1000, Gate::Trial),
                (1, 1900, Gate::Refuse),
                (2, 1900, Gate::Pass),
                (1, 2000, Gate::Trial),
                // The ninth to last is forgotten, and takes the common turn.
                (0, 2100, Gate::Trial),
                (0, 2200, Gate::Refuse),
            ] {
                let got = try_at(&mut exit, (proto, net), at(ms), HEARD)?;
                assert_eq!(got, gate, "{proto}, {net}, {ms}");
            }
            assert_eq!(accept(&mut exit, 1)?, proto == 6);
            // The same ports again, now in a connection that passes.
            let trial = (reply(&sent(6, "2001:db8:1::1")?), true);
            keep_last(&mut exit.asked, trial, ASKED);
            exit.state = State::Closed;
            assert_eq!(try_at(&mut exit, (6, 1), at(3000), HEARD)?, Gate::Pass);
            assert!(!accept(&mut exit, 1)?);
        }
        // Pings without an answer take nothing from TCP.
        let mut exit = in_state(State::Works);
        accept(&mut exit, 1)?;
        exit.state = State::Closed;
        for (proto, ms, gate) in [
            (58, 0, Gate::Pass),
            (6, 0, Gate::Pass),
            (58, 1000, Gate::Trial),
            (6, 1100, Gate::Trial),
            (58, 1900, Gate::Refuse),
        ] {
            let got = try_at(&mut exit, (proto, 1), at(ms), HEARD)?;
            assert_eq!(got, gate, "{proto}, {ms}");
        }
        // One whose silence closed the exit does not pass again.
        let mut exit = in_state(State::Works);
        accept(&mut exit, 1)?;
        accept(&mut exit, 2)?;
        for (net, ms) in [(1, 0), (2, 0), (1, 1000), (2, 1000)] {
            assert_eq!(try_at(&mut exit, (6, net), at(ms), HEARD)?, Gate::Pass);
        }
        for net in [1, 2] {
            assert_eq!(try_at(&mut exit, (6, net), at(4000), HEARD)?, Gate::Trial);
        }
        Ok(())
    }

    #[test]
    fn each_closing_lets_a_good_network_pass_once_more() -> Result<(), Box<dyn std::error::Error>> {
        let start = Instant::now();
        let at = |ms| start + Duration::from_millis(ms);
        let mut exit = in_state(State::Works);
        for net in [1, 2] {
            accept(&mut exit, net)?;
        }
        for closing in 0..3 {
            exit.state = State::Works;
            let first = closing * 600_000;
            let dead = 100 + 3 * u16::try_from(closing)?;
            for (net, ms) in [(dead, 0), (dead + 1, 0), (dead, 1000), (dead + 2, 4000)] {
                try_at(&mut exit, (6, net), at(first + ms), HEARD)?;
            }
            assert!(exit.closed(), "{closing}");
            // Network 2 answers first, and nothing looks at the replies of network 1.
            for (proto, net, ms, gate) in [
                (17, 1, 4100, Gate::Pass),
                (6, 1, 4100, Gate::Pass),
                (17, 1, 5200, Gate::Trial),
                (17, 2, 5200, Gate::Pass),
            ] {
                let got = try_at(&mut exit, (proto, net), at(first + ms), HEARD)?;
                assert_eq!(got, gate, "{closing}, {proto}, {net}");
            }
            accept(&mut exit, 2)?;
        }
        Ok(())
    }

    #[test]
    fn a_late_udp_packet_does_not_open_a_dead_exit_for_good()
    -> Result<(), Box<dyn std::error::Error>> {
        let start = Instant::now();
        let mut exit = in_state(State::Works);
        let mut passed = 0;
        for second in 0..60 {
            let now = start + Duration::from_secs(second);
            if [2, 4, 7, 13, 26].contains(&second) {
                let packet = reply(&sent(17, "2001:db8:9::1")?);
                exit.works(global(&packet.src).ok_or("global")?, &packet, false);
            }
            for net in 1..=4 {
                passed += u16::from(try_at(&mut exit, (6, net), now, HEARD)? == Gate::Pass);
            }
        }
        assert!(exit.closed() && passed <= 80, "{passed} of 240");
        Ok(())
    }

    #[test]
    fn a_slow_answer_opens_the_exit_of_a_busy_lan() -> Result<(), Box<dyn std::error::Error>> {
        let start = Instant::now();
        let mut exit = closed();
        for i in 0..58 {
            let now = start + SHARED_TRIAL * u32::from(i);
            assert_eq!(try_at(&mut exit, (6, i), now, HEARD)?, Gate::Trial);
        }
        assert!(accept(&mut exit, 0)? && !exit.closed());
        Ok(())
    }

    #[test]
    fn a_few_dead_networks_a_second_leave_trials_to_others()
    -> Result<(), Box<dyn std::error::Error>> {
        let start = Instant::now();
        let mut exit = in_state(State::Works);
        let mut refused = 0;
        // Five new dead networks a second, and a good host after each quiet 10 s.
        for i in 0..18_000_u16 {
            let now = start + Duration::from_millis(u64::from(i) * 200);
            try_at(&mut exit, (6, 1000 + i), now, HEARD)?;
            if i % 50 == 49 {
                let now = now + Duration::from_millis(100);
                // More good networks than are remembered.
                let net = i / 50 % 20;
                match try_at(&mut exit, (6, net), now, HEARD)? {
                    Gate::Refuse => refused += 1,
                    Gate::Pass | Gate::Trial => drop(accept(&mut exit, net)?),
                }
            }
        }
        assert!(refused <= 18, "{refused} of 360");
        Ok(())
    }

    #[test]
    fn many_closings_are_logged_once() -> Result<(), Box<dyn std::error::Error>> {
        let start = Instant::now();
        let mut exit = in_state(State::Works);
        // Ten closings in 5 minutes, and one after a quiet time.
        for (i, at) in (0..10).map(|i| i * 30).chain([700]).enumerate() {
            accept(&mut exit, 1)?;
            let net = 100 + 3 * u16::try_from(i)?;
            for (net, ms) in [(net, 0), (net + 1, 0), (net, 100), (net + 2, 4000)] {
                let now = start + Duration::from_secs(at) + Duration::from_millis(ms);
                try_at(&mut exit, (6, net), now, HEARD)?;
            }
            assert!(exit.closed(), "{at}");
            assert_eq!(exit.quiet, i != 0 && at != 700, "{at}");
        }
        Ok(())
    }

    #[test]
    fn only_an_accepted_trial_is_told_from_the_rest() -> Result<(), Box<dyn std::error::Error>> {
        let start = Instant::now();
        let at = |s| start + Duration::from_secs(s);
        let mut exit = closed();
        for net in [2, 3] {
            let gate = try_at(&mut exit, (6, net), at(net.into()), HEARD)?;
            assert_eq!(gate, Gate::Trial);
        }
        // The first passed before the exit closed.
        assert!(!accept(&mut exit, 1)? && !exit.closed());
        assert!(accept(&mut exit, 2)?);
        // The second trial is accepted while the exit is open.
        let late = reply(&sent(6, "2001:db8:3::1")?);
        assert!(!exit.settled(&late, &tcp6(0x12)) && exit.settled(&late, &tcp6(0x10)));
        assert!(accept(&mut exit, 3)? && !accept(&mut exit, 3)?);
        // A later connection with the addresses and ports of a trial is not one.
        exit = closed();
        assert_eq!(try_at(&mut exit, (6, 4), at(10), HEARD)?, Gate::Trial);
        exit.state = State::Works;
        assert_eq!(try_at(&mut exit, (6, 4), at(20), HEARD)?, Gate::Pass);
        assert!(!accept(&mut exit, 4)? && exit.settled(&late, &tcp6(0x10)));
        // While a network has not answered, any reply counts.
        assert_eq!(try_at(&mut exit, (6, 5), at(21), HEARD)?, Gate::Pass);
        assert!(!exit.settled(&late, &tcp6(0x10)));
        Ok(())
    }

    #[test]
    fn another_exit_starts_unjudged() {
        let key = |n| Some(crate::tests::node([n; 32]));
        let mut slot = super::super::ExitSlot::new(66, (0, u16::MAX), [192, 0, 2, 1].into(), None);
        slot.set(key(2), true, true);
        slot.exit6 = closed();
        exit_nat::set_ipv6(66, Some(false));
        slot.set(key(2), true, true);
        assert!(slot.exit6.closed() && exit_nat::ipv6(66) == Some(false));
        slot.set(key(3), true, true);
        assert!(!slot.exit6.closed() && exit_nat::ipv6(66).is_none());
    }

    #[test]
    fn only_new_connections_to_the_internet_are_refused() -> Result<(), std::net::AddrParseError> {
        let syn = sent(6, "2001:db8::1")?;
        let open = Packet {
            tcp_initial_syn: false,
            ..syn
        };
        let answer = Packet {
            echo: Some(false),
            ..sent(58, "2001:db8::1")?
        };
        let error = Packet {
            echo: None,
            ..answer
        };
        assert!(starts(&syn) && starts(&sent(17, "2001:db8::1")?));
        assert!(starts(&sent(58, "2001:db8::1")?));
        assert!(!starts(&open) && !starts(&answer) && !starts(&error));
        assert!(!starts(&sent(LATER_FRAGMENT, "2001:db8::1")?));
        for ip in ["64:ff9b::1", "fd7a:115c:a1e0::2", "fe80::1", "192.0.2.1"] {
            assert_eq!(global(&ip.parse()?), None, "{ip}");
        }
        Ok(())
    }
}
