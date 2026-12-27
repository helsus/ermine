//! Sockets kept open after use, so late answers and FINs find a socket.

use std::collections::VecDeque;
use std::io;
#[cfg(test)]
use std::net::SocketAddr;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use tokio::net::{TcpStream, UdpSocket};

use super::BURST;

const MAX_DRAINING: usize = 64;

pub(super) enum DrainSocket {
    Udp(UdpSocket),
    Tcp(TcpStream),
}

pub(super) struct Draining {
    pub(super) socket: DrainSocket,
    expires: Instant,
}

impl Draining {
    fn poll(&self, cx: &mut Context<'_>) -> bool {
        for _ in 0..BURST {
            let result = match &self.socket {
                DrainSocket::Udp(s) => match s.poll_recv_ready(cx) {
                    Poll::Pending => return false,
                    Poll::Ready(Err(_)) => return true,
                    // Receiving also consumes pending asynchronous UDP errors.
                    Poll::Ready(Ok(())) => s.try_recv_from(&mut [0; 1]).map(|_| 1),
                },
                DrainSocket::Tcp(s) => match s.poll_read_ready(cx) {
                    Poll::Pending => return false,
                    Poll::Ready(Err(_)) => return true,
                    Poll::Ready(Ok(())) => s.try_read(&mut [0; 4096]),
                },
            };
            match result {
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                Ok(0) | Err(_) if matches!(self.socket, DrainSocket::Tcp(_)) => return true,
                Ok(_) | Err(_) => {}
            }
        }
        // Bounded so a flood cannot starve queries or expiry: come back.
        cx.waker().wake_by_ref();
        false
    }
}

pub(super) struct Drains {
    pub(super) sockets: VecDeque<Draining>,
    grace: Duration,
}

impl Drains {
    pub(super) fn new(grace: Duration) -> Self {
        Self {
            sockets: VecDeque::with_capacity(MAX_DRAINING),
            grace,
        }
    }
    pub(super) fn push(&mut self, socket: UdpSocket, now: Instant) {
        self.insert(DrainSocket::Udp(socket), now);
    }
    pub(super) fn tcp(&mut self, stream: TcpStream, now: Instant) {
        if rustix::net::shutdown(&stream, rustix::net::Shutdown::Write)
            .is_err_and(|e| e != rustix::io::Errno::NOTCONN)
        {
            return;
        }
        self.insert(DrainSocket::Tcp(stream), now);
    }
    fn insert(&mut self, socket: DrainSocket, now: Instant) {
        if self.sockets.len() == MAX_DRAINING {
            self.sockets.pop_front();
        }
        self.sockets.push_back(Draining {
            socket,
            expires: now + self.grace,
        });
    }
    pub(super) fn expire(&mut self, now: Instant) {
        self.sockets.retain(|s| now < s.expires);
    }
    pub(super) fn clear(&mut self) {
        self.sockets.clear();
    }
    pub(super) fn next_deadline(&self) -> Option<Instant> {
        self.sockets.iter().map(|s| s.expires).min()
    }
    pub(super) fn poll(&mut self, cx: &mut Context<'_>) {
        self.sockets.retain(|s| !s.poll(cx));
    }
    #[cfg(test)]
    pub(super) async fn step(&mut self) {
        let wait = tokio::time::sleep(Duration::from_millis(20));
        let mut wait = std::pin::pin!(wait);
        std::future::poll_fn(|cx| {
            self.poll(cx);
            wait.as_mut().poll(cx)
        })
        .await;
        self.expire(Instant::now());
    }
    #[cfg(test)]
    pub(super) fn len(&self) -> usize {
        self.sockets.len()
    }
    #[cfg(test)]
    fn udp_addrs(&self) -> Vec<SocketAddr> {
        self.sockets
            .iter()
            .filter_map(|s| match &s.socket {
                DrainSocket::Udp(u) => u.local_addr().ok(),
                DrainSocket::Tcp(_) => None,
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;

    use super::super::DRAIN_GRACE;
    use super::super::test_util::{all_closed, socket_inode, tcp_pair, udp};

    #[tokio::test]
    async fn tcp_drain_deadline_cap_and_clear_close_silent_peers() {
        let now = Instant::now();
        let mut drains = Drains::new(DRAIN_GRACE);
        let (client, mut peer) = tcp_pair();
        drains.tcp(client, now);
        assert_eq!(peer.read(&mut [0; 1]).expect("FIN"), 0);
        drains.expire(
            (now + DRAIN_GRACE)
                .checked_sub(Duration::from_nanos(1))
                .expect("before deadline"),
        );
        assert_eq!(drains.len(), 1);
        drains.expire(now + DRAIN_GRACE);
        assert_eq!(drains.len(), 0);
        let (client, mut peer2) = tcp_pair();
        drains.tcp(client, now);
        for _ in 1..MAX_DRAINING {
            drains.push(udp(), now);
        }
        let capacity = drains.sockets.capacity();
        let last = udp();
        let last_socket = [socket_inode(&last)];
        drains.push(last, now);
        assert_eq!(drains.len(), MAX_DRAINING);
        assert_eq!(drains.sockets.capacity(), capacity);
        assert!(
            drains
                .sockets
                .iter()
                .all(|s| matches!(s.socket, DrainSocket::Udp(_)))
        );
        assert_eq!(peer2.read(&mut [0; 1]).expect("evicted FIN"), 0);
        let (client, mut peer3) = tcp_pair();
        drains.tcp(client, now);
        drains.clear();
        assert_eq!(drains.len(), 0);
        assert_eq!(drains.sockets.capacity(), capacity);
        assert_eq!(peer3.read(&mut [0; 1]).expect("stop FIN"), 0);
        assert!(all_closed(&last_socket));
    }

    #[tokio::test]
    async fn draining_cap_evicts_in_release_order_even_with_equal_deadlines() {
        let now = Instant::now();
        let mut drains = Drains::new(DRAIN_GRACE);
        let capacity = drains.sockets.capacity();
        let mut expected = Vec::new();
        for _ in 0..MAX_DRAINING + 2 {
            let s = udp();
            expected.push(s.local_addr().expect("addr"));
            drains.push(s, now);
        }
        assert_eq!(drains.udp_addrs(), expected[2..]);
        assert_eq!(drains.sockets.capacity(), capacity);
        drains.clear();
        assert_eq!(drains.len(), 0);
        assert_eq!(drains.sockets.capacity(), capacity);
    }
}
