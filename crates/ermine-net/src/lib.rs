//! Host networking: rtnetlink (links, addresses, routes, rules), the
//! firewall backends, policy routing for exit nodes and the `er-routing`
//! thread that keeps routes and rules in place.

pub mod firewall;
/// Sibling crates can't open raw netlink sockets.
/// ```compile_fail
/// let socket = ermine_net::netlink::socket(0);
/// ```
pub mod netlink;

pub mod routing;

mod follow;

pub mod lans;

pub mod underlay;

pub mod helper;

pub mod cleanup;

pub mod manager;

pub mod conntrack;

#[cfg(test)]
mod testing;

/// Appends the items not yet held, in order. True if any was new.
pub(crate) fn adopt<T: PartialEq>(held: &mut Vec<T>, new: impl IntoIterator<Item = T>) -> bool {
    let before = held.len();
    for item in new {
        if !held.contains(&item) {
            held.push(item);
        }
    }
    held.len() > before
}
