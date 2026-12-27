use std::collections::HashMap;
use std::fs::File;
use std::io;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::sync::{Arc, LazyLock, Mutex, MutexGuard};

use super::{read_polled, tun_readable};

static REGISTRY: LazyLock<Arc<Registry>> = LazyLock::new(|| Arc::new(Registry::default()));

#[derive(Default)]
struct Registry {
    inner: Mutex<Entries>,
}
#[derive(Default)]
struct Entries {
    frozen: bool,
    next: usize,
    pending: HashMap<usize, Pending>,
    retained: Vec<Resource>,
    released: Vec<ExitLeaseId>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExitLeaseId {
    owner: String,
    session: ExitSessionId,
    attachment: ExitAttachmentId,
}

macro_rules! nonzero_id {
    ($name:ident, $what:literal) => {
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub struct $name(std::num::NonZeroU64);
        impl $name {
            pub fn new(value: u64) -> io::Result<Self> {
                std::num::NonZeroU64::new(value)
                    .map(Self)
                    .ok_or_else(|| super::invalid($what))
            }
        }
    };
}
nonzero_id!(ExitSessionId, "zero exit session");
nonzero_id!(ExitAttachmentId, "zero exit attachment");

impl ExitLeaseId {
    pub fn new(
        owner: String,
        session: ExitSessionId,
        attachment: ExitAttachmentId,
    ) -> io::Result<Self> {
        if owner.is_empty() || !owner.is_ascii() {
            return Err(super::invalid("invalid exit lease identity"));
        }
        Ok(Self {
            owner,
            session,
            attachment,
        })
    }
}

impl serde::Serialize for ExitLeaseId {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        (&self.owner, self.session.0.get(), self.attachment.0.get()).serialize(s)
    }
}
impl<'de> serde::Deserialize<'de> for ExitLeaseId {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        use serde::de::Error as _;
        let (owner, session, attachment) = <(String, u64, u64)>::deserialize(d)?;
        let session = ExitSessionId::new(session).map_err(D::Error::custom)?;
        let attachment = ExitAttachmentId::new(attachment).map_err(D::Error::custom)?;
        Self::new(owner, session, attachment).map_err(D::Error::custom)
    }
}

pub struct ReleasedExit {
    id: ExitLeaseId,
}
impl ReleasedExit {
    pub fn identity(&self) -> &ExitLeaseId {
        &self.id
    }
}

struct Pending {
    socket: Arc<UnixStream>,
    exit: Option<ExitLeaseId>,
    // Once written, the helper may queue a descriptor for it.
    written: bool,
}
impl Pending {
    fn escrow(self) -> Resource {
        Resource {
            kind: RetentionKind::Escrow,
            exit: self.exit,
            fd: self.socket,
        }
    }
}

impl Entries {
    fn entry(&mut self, id: usize) -> io::Result<&mut Pending> {
        self.pending
            .get_mut(&id)
            .ok_or_else(|| io::ErrorKind::Interrupted.into())
    }

    fn insert(&mut self, entry: Pending) -> io::Result<usize> {
        if self.frozen {
            return Err(io::ErrorKind::Interrupted.into());
        }
        let id = self.next;
        self.next = id
            .checked_add(1)
            .ok_or_else(|| super::invalid("TUN identity exhausted"))?;
        self.pending.insert(id, entry);
        Ok(id)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum RetentionKind {
    Tun = 1,
    Escrow = 2,
    Claim = 3,
}

impl RetentionKind {
    pub fn tag(self) -> u8 {
        self as u8
    }

    pub fn from_tag(tag: u8) -> io::Result<Self> {
        match tag {
            1 => Ok(Self::Tun),
            2 => Ok(Self::Escrow),
            3 => Ok(Self::Claim),
            _ => Err(super::invalid("unknown retention role")),
        }
    }
}

#[derive(Clone)]
struct Resource {
    kind: RetentionKind,
    exit: Option<ExitLeaseId>,
    fd: Arc<dyn AsFd + Send + Sync>,
}
impl Resource {
    fn new(kind: RetentionKind, exit: Option<ExitLeaseId>, fd: File) -> Self {
        Self {
            kind,
            exit,
            fd: Arc::new(fd),
        }
    }
}

pub struct ExitDelivery {
    file: File,
    _pin: Resource,
}
impl AsFd for ExitDelivery {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.file.as_fd()
    }
}

pub struct RetentionSnapshot {
    resources: Vec<Resource>,
    released: Vec<ExitLeaseId>,
}

impl RetentionSnapshot {
    pub fn descriptors(&self) -> impl Iterator<Item = (RetentionKind, BorrowedFd<'_>)> {
        self.resources.iter().map(|r| (r.kind, r.fd.as_fd()))
    }

    pub fn len(&self) -> usize {
        self.resources.len()
    }

    pub fn exit_tags(&self) -> Vec<Option<ExitLeaseId>> {
        self.resources.iter().map(|r| r.exit.clone()).collect()
    }

    pub fn released_exits(&self) -> &[ExitLeaseId] {
        &self.released
    }
}

impl Registry {
    fn lock(&self) -> MutexGuard<'_, Entries> {
        crate::small::lock(&self.inner)
    }

    fn register(
        self: &Arc<Self>,
        stream: UnixStream,
        exit: Option<ExitLeaseId>,
    ) -> io::Result<TunRequest> {
        stream.set_nonblocking(true)?;
        let socket = Arc::new(stream);
        let mut held = self.lock();
        if exit.as_ref().is_some_and(|id| held.released.contains(id)) {
            return Err(super::invalid("released exit request"));
        }
        let id = held.insert(Pending {
            socket: Arc::clone(&socket),
            exit,
            written: false,
        })?;
        Ok(TunRequest {
            registration: Registration {
                id,
                registry: Arc::clone(self),
            },
            socket,
            phase: Phase::Registered,
        })
    }

    fn freeze(&self) {
        let mut held = self.lock();
        held.frozen = true;
        let pending = std::mem::take(&mut held.pending);
        for entry in pending.into_values() {
            held.retained.push(entry.escrow());
        }
    }

    fn release(&self) {
        self.freeze();
        let retained = std::mem::take(&mut self.lock().retained);
        drop(retained);
    }

    // True when a written request may still queue a descriptor: it moves to escrow.
    // An unwritten one is dropped after unlocking.
    fn abandon(&self, id: usize) -> bool {
        let mut held = self.lock();
        let Some(entry) = held.pending.remove(&id) else {
            return false;
        };
        if !entry.written {
            drop(held);
            return false;
        }
        held.retained.push(entry.escrow());
        true
    }

    fn abort(&self, id: usize) {
        let discarded = self.lock().pending.remove(&id);
        drop(discarded);
    }

    fn snapshot(&self) -> RetentionSnapshot {
        let held = self.lock();
        RetentionSnapshot {
            resources: held.retained.clone(),
            released: held.released.clone(),
        }
    }

    fn acquire_exit(
        &self,
        id: ExitLeaseId,
        create: impl FnOnce() -> io::Result<File>,
    ) -> io::Result<ExitDelivery> {
        self.acquire_exit_with(id, create, |fd| fd.try_clone_to_owned())
    }

    fn acquire_exit_with(
        &self,
        id: ExitLeaseId,
        create: impl FnOnce() -> io::Result<File>,
        duplicate: impl FnOnce(BorrowedFd<'_>) -> io::Result<OwnedFd>,
    ) -> io::Result<ExitDelivery> {
        let mut held = self.lock();
        if held.frozen {
            return Err(io::ErrorKind::Interrupted.into());
        }
        if held.released.contains(&id) {
            return Err(super::invalid("released exit lease"));
        }
        if held
            .retained
            .iter()
            .any(|r| r.kind == RetentionKind::Escrow && r.exit.as_ref() == Some(&id))
        {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "uncertain exit holder",
            ));
        }
        if let Some(resource) = held
            .retained
            .iter()
            .find(|r| r.kind == RetentionKind::Tun && r.exit.as_ref() == Some(&id))
        {
            let file = File::from(duplicate(resource.fd.as_fd())?);
            return Ok(ExitDelivery {
                file,
                _pin: resource.clone(),
            });
        }
        let resource = Resource::new(RetentionKind::Tun, Some(id), create()?);
        let file = File::from(duplicate(resource.fd.as_fd())?);
        held.retained.push(resource.clone());
        Ok(ExitDelivery {
            file,
            _pin: resource,
        })
    }

    fn release_exit(&self, id: &ExitLeaseId) -> io::Result<ReleasedExit> {
        let mut held = self.lock();
        if held.frozen {
            return Err(io::ErrorKind::Interrupted.into());
        }
        if held
            .pending
            .values()
            .any(|entry| entry.exit.as_ref() == Some(id))
            || held
                .retained
                .iter()
                .any(|r| r.kind == RetentionKind::Escrow && r.exit.as_ref() == Some(id))
        {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "uncertain exit delivery",
            ));
        }
        for resource in &held.retained {
            if resource.kind == RetentionKind::Tun
                && resource.exit.as_ref() == Some(id)
                && Arc::strong_count(&resource.fd) != 1
            {
                return Err(io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "exit handover in progress",
                ));
            }
        }
        held.retained
            .retain(|r| r.kind != RetentionKind::Tun || r.exit.as_ref() != Some(id));
        if !held.released.contains(id) {
            held.released.push(id.clone());
        }
        Ok(ReleasedExit { id: id.clone() })
    }
}

struct Registration {
    id: usize,
    registry: Arc<Registry>,
}

impl Drop for Registration {
    fn drop(&mut self) {
        // Escrow may hold a queued TUN: the supervisor recovers, then fails.
        if self.registry.abandon(self.id) && Arc::ptr_eq(&self.registry, &REGISTRY) {
            super::lost();
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Phase {
    Registered,
    AwaitReply,
    AwaitFd,
}

pub struct TunRequest {
    registration: Registration,
    socket: Arc<UnixStream>,
    phase: Phase,
}
impl TunRequest {
    fn require(&self, phase: Phase) -> io::Result<()> {
        if self.phase == phase {
            Ok(())
        } else {
            Err(super::invalid("unexpected TUN request phase"))
        }
    }

    pub fn send(mut self, bytes: &[u8]) -> io::Result<TunRequest> {
        self.require(Phase::Registered)?;
        let (registry, id) = (&self.registration.registry, self.registration.id);
        registry.lock().entry(id)?;
        let deadline = std::time::Instant::now() + std::time::Duration::from_millis(500);
        if let Err(error) = super::write_until(&self.socket, bytes, deadline) {
            registry.abort(id);
            return Err(error);
        }
        registry.lock().entry(id)?.written = true;
        self.phase = Phase::AwaitReply;
        Ok(self)
    }

    pub fn reply(mut self) -> io::Result<TunRequest> {
        self.require(Phase::AwaitReply)?;
        let (registry, id) = (&self.registration.registry, self.registration.id);
        let bytes = read_polled(&self.socket, &mut || {
            if registry.lock().frozen {
                Err(io::ErrorKind::Interrupted.into())
            } else {
                Ok(std::time::Duration::from_millis(20))
            }
        })?;
        let reply: Result<(), String> = crate::wire::decode(&bytes)?;
        if let Err(error) = reply {
            registry.abort(id);
            return Err(io::Error::other(error));
        }
        registry.lock().entry(id)?;
        self.phase = Phase::AwaitFd;
        Ok(self)
    }

    pub fn receive(self) -> io::Result<File> {
        self.receive_with(File::try_clone)
    }

    fn receive_with(self, deliver: impl FnOnce(&File) -> io::Result<File>) -> io::Result<File> {
        self.require(Phase::AwaitFd)?;
        loop {
            let mut held = self.registration.registry.lock();
            let exit = held.entry(self.registration.id)?.exit.clone();
            match super::recv_fd_retained(&*self.socket, &mut |fd| {
                held.retained
                    .push(Resource::new(RetentionKind::Claim, None, File::from(fd)));
            }) {
                Ok(Some((super::TUN, fd))) => {
                    let file = Arc::new(File::from(fd));
                    held.retained.push(Resource {
                        kind: RetentionKind::Tun,
                        exit,
                        fd: file.clone(),
                    });
                    held.pending.remove(&self.registration.id);
                    // Retention precedes delivery, including failure to duplicate the fd.
                    drop(held);
                    return deliver(&file);
                }
                Ok(Some((_, fd))) => {
                    // An unexpected domain must not drop the last received reference.
                    held.retained
                        .push(Resource::new(RetentionKind::Claim, None, File::from(fd)));
                    return Err(super::invalid("unexpected TUN descriptor domain"));
                }
                Ok(None) => return Err(io::ErrorKind::UnexpectedEof.into()),
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                    ) => {}
                Err(error) => return Err(error),
            }
            drop(held);
            tun_readable(&self.socket)?;
        }
    }
}

pub fn exit_tun_request(stream: UnixStream, id: ExitLeaseId) -> io::Result<TunRequest> {
    REGISTRY.register(stream, Some(id))
}

pub fn stop_tun() {
    REGISTRY.freeze();
}

pub fn release_retention() {
    REGISTRY.release();
}

pub fn retention_snapshot() -> RetentionSnapshot {
    REGISTRY.snapshot()
}

/// Retain ownership even when cloning for delivery fails.
pub fn retain_created(file: File) -> io::Result<File> {
    let resource = Resource::new(RetentionKind::Tun, None, file);
    let delivered = resource.fd.as_fd().try_clone_to_owned().map(File::from);
    REGISTRY.lock().retained.push(resource);
    delivered
}

pub fn retain_tun(file: &File) -> io::Result<()> {
    REGISTRY
        .lock()
        .retained
        .push(Resource::new(RetentionKind::Tun, None, file.try_clone()?));
    Ok(())
}

pub fn acquire_exit_tun(
    id: ExitLeaseId,
    create: impl FnOnce() -> io::Result<File>,
) -> io::Result<ExitDelivery> {
    REGISTRY.acquire_exit(id, create)
}

/// Release after both loop holders are drained. Snapshots must finish first.
pub fn release_exit_tun(id: &ExitLeaseId) -> io::Result<ReleasedExit> {
    REGISTRY.release_exit(id)
}

pub fn retain_claims(files: &[BorrowedFd<'_>]) -> io::Result<()> {
    let retained = files
        .iter()
        .map(|fd| {
            fd.try_clone_to_owned()
                .map(|fd| Resource::new(RetentionKind::Claim, None, File::from(fd)))
        })
        .collect::<io::Result<Vec<_>>>()?;
    let mut held = REGISTRY.lock();
    if held.frozen {
        return Err(io::ErrorKind::Interrupted.into());
    }
    held.retained.extend(retained);
    Ok(())
}

pub struct IncomingBatch {
    registry: Arc<Registry>,
    resources: Vec<Resource>,
    pinned: Vec<Resource>,
}
impl Default for IncomingBatch {
    fn default() -> Self {
        Self {
            registry: Arc::clone(&REGISTRY),
            resources: Vec::new(),
            pinned: Vec::new(),
        }
    }
}
impl IncomingBatch {
    pub fn push_exit(
        &mut self,
        kind: RetentionKind,
        exit: Option<ExitLeaseId>,
        fd: OwnedFd,
    ) -> io::Result<()> {
        let Some(id) = exit else {
            self.push(kind, fd);
            return Ok(());
        };
        let mut held = self.registry.lock();
        if held.released.contains(&id) || kind == RetentionKind::Claim {
            self.resources
                .push(Resource::new(RetentionKind::Claim, None, File::from(fd)));
            return Err(super::invalid("invalid retained exit identity"));
        }
        let resource = Resource::new(kind, Some(id), File::from(fd));
        held.retained.push(resource.clone());
        self.pinned.push(resource);
        Ok(())
    }
    pub fn push(&mut self, kind: RetentionKind, fd: OwnedFd) {
        self.resources
            .push(Resource::new(kind, None, File::from(fd)));
    }
}
impl Drop for IncomingBatch {
    fn drop(&mut self) {
        self.registry.lock().retained.append(&mut self.resources);
    }
}

pub(super) fn accepting() -> bool {
    !REGISTRY.lock().frozen
}

pub fn tun_channel(stream: &UnixStream) -> io::Result<usize> {
    stream.set_nonblocking(true)?;
    let socket = Arc::new(stream.try_clone()?);
    REGISTRY.lock().insert(Pending {
        socket,
        exit: None,
        written: true,
    })
}
pub fn forget_tun_channel(token: usize) {
    REGISTRY.abort(token);
}
pub fn receive_tun(token: usize) -> io::Result<File> {
    let socket = Arc::clone(&REGISTRY.lock().entry(token)?.socket);
    TunRequest {
        registration: Registration {
            id: token,
            registry: Arc::clone(&REGISTRY),
        },
        socket,
        phase: Phase::AwaitFd,
    }
    .receive()
}

#[cfg(test)]
mod tests {
    use super::super::write;
    use super::*;

    #[test]
    fn releasing_parent_retention_leaves_the_helper_as_last_owner() -> io::Result<()> {
        let registry = Registry::default();
        let helper = Arc::new(File::open("/dev/null")?);
        registry.lock().retained.push(Resource {
            kind: RetentionKind::Tun,
            exit: None,
            fd: helper.clone(),
        });
        assert_eq!(Arc::strong_count(&helper), 2);
        registry.release();
        assert_eq!(Arc::strong_count(&helper), 1);
        assert!(registry.lock().frozen);
        assert_eq!(registry.snapshot().len(), 0);
        Ok(())
    }

    #[test]
    fn tagged_import_is_pinned_and_malformed_rights_remain_retained() -> io::Result<()> {
        let registry = Arc::new(Registry::default());
        let id = exit("import tailnet 7", 1, 1)?;
        let mut batch = incoming(&registry);
        batch.push_exit(
            RetentionKind::Tun,
            Some(id.clone()),
            File::open("/dev/null")?.into(),
        )?;
        assert_eq!(registry.snapshot().exit_tags(), [Some(id.clone())]);
        assert!(registry.release_exit(&id).is_err());
        drop(batch);
        registry.release_exit(&id)?;
        let mut batch = incoming(&registry);
        assert!(
            batch
                .push_exit(
                    RetentionKind::Tun,
                    Some(id),
                    File::open("/dev/null")?.into()
                )
                .is_err()
        );
        drop(batch);
        assert_eq!(counts(&registry), (0, [0, 0, 1]));
        Ok(())
    }

    #[test]
    fn failed_helper_duplication_retains_nothing() -> io::Result<()> {
        use std::io::Read as _;
        let registry = Registry::default();
        let id = exit("delivery tailnet 7", 1, 1)?;
        let (file, mut peer) = UnixStream::pair()?;
        peer.set_nonblocking(true)?;
        let error = registry
            .acquire_exit_with(
                id.clone(),
                || Ok(File::from(OwnedFd::from(file))),
                |_| Err(io::Error::from_raw_os_error(libc::EMFILE)),
            )
            .err()
            .unwrap();
        assert_eq!(error.raw_os_error(), Some(libc::EMFILE));
        assert_eq!(counts(&registry), (0, [0; 3]));
        assert_eq!(peer.read(&mut [0])?, 0);
        drop(registry.acquire_exit(id.clone(), || File::open("/dev/null"))?);
        registry.release_exit(&id)?;
        assert_eq!(counts(&registry), (0, [0; 3]));
        Ok(())
    }

    #[test]
    fn temporary_helper_deliveries_prevent_early_release() -> io::Result<()> {
        let registry = Registry::default();
        let id = exit("delivery tailnet 7", 1, 1)?;
        let first = registry.acquire_exit(id.clone(), || File::open("/dev/null"))?;
        let second =
            registry.acquire_exit(id.clone(), || Err(io::Error::other("duplicate create")))?;
        assert_eq!(
            registry.release_exit(&id).err().map(|e| e.kind()),
            Some(io::ErrorKind::WouldBlock)
        );
        drop(first);
        assert_eq!(
            registry.release_exit(&id).err().map(|e| e.kind()),
            Some(io::ErrorKind::WouldBlock)
        );
        drop(second);
        registry.release_exit(&id)?;
        assert_eq!(counts(&registry), (0, [0; 3]));
        Ok(())
    }

    #[test]
    fn tagged_exit_acquire_release_and_handover_table() -> io::Result<()> {
        let id = exit("server tailnet 7", 1, 1)?;
        let other = exit("other tailnet 7", 1, 1)?;
        let session = exit("server tailnet 7", 2, 1)?;
        let epoch = exit("server tailnet 7", 1, 2)?;
        for tag in [&id, &other, &session, &epoch] {
            assert_eq!(
                crate::wire::decode::<ExitLeaseId>(&crate::wire::encode(tag))?,
                *tag
            );
        }
        for (snapshot, matching, success, survives) in [
            (false, true, true, false),
            (false, false, true, true),
            (true, true, false, true),
            (true, false, true, true),
        ] {
            let registry = Registry::default();
            let file = registry.acquire_exit(id.clone(), || File::open("/dev/null"))?;
            drop(file);
            assert!(
                registry
                    .acquire_exit(id.clone(), || Err(io::Error::other("duplicate create")))
                    .is_ok()
            );
            let held = snapshot.then(|| registry.snapshot());
            let releasing = if matching { &id } else { &other };
            assert_eq!(registry.release_exit(releasing).is_ok(), success);
            assert_eq!(
                registry
                    .acquire_exit(id.clone(), || Err(io::Error::other("unexpected create")))
                    .is_ok(),
                survives
            );
            drop(held);
            let released = registry.release_exit(&id)?;
            assert_eq!(released.identity(), &id);
            assert!(registry.release_exit(&id).is_ok());
            assert!(
                registry
                    .acquire_exit(id.clone(), || File::open("/dev/null"))
                    .is_err()
            );
            assert_eq!(
                registry
                    .snapshot()
                    .released_exits()
                    .iter()
                    .filter(|seen| **seen == id)
                    .count(),
                1
            );
        }
        Ok(())
    }

    #[test]
    fn tagged_uncertain_delivery_cannot_certify_release() -> io::Result<()> {
        for (phase, frozen, permitted) in [
            (0, false, true),
            (1, false, false),
            (2, false, false),
            (0, true, false),
            (1, true, false),
            (2, true, false),
        ] {
            let registry = Arc::new(Registry::default());
            let (stream, _peer) = UnixStream::pair()?;
            let id = exit("server tailnet 7", 1, 1)?;
            let registered = registry.register(stream, Some(id.clone()))?;
            if phase >= 1 {
                registry.lock().entry(registered.registration.id)?.written = true;
            }
            if frozen {
                registry.freeze();
            }
            drop(registered);
            assert_eq!(
                registry.release_exit(&id).is_ok(),
                permitted,
                "{phase} {frozen}"
            );
            if !permitted {
                let snapshot = registry.snapshot();
                assert_eq!(snapshot.exit_tags(), vec![Some(id)]);
                assert_eq!(
                    snapshot.descriptors().next().map(|(kind, _)| kind),
                    Some(RetentionKind::Escrow)
                );
            }
        }
        Ok(())
    }

    #[test]
    fn exit_wire_ids_reject_malformed_and_zero_generations() {
        for (owner, session, epoch, valid) in [
            ("server tailnet 7", 1, 1, true),
            ("", 1, 1, false),
            ("server tailnet 7", 0, 1, false),
            ("server tailnet 7", 1, 0, false),
        ] {
            let bytes = crate::wire::encode(&(owner, session, epoch));
            assert_eq!(crate::wire::decode::<ExitLeaseId>(&bytes).is_ok(), valid);
        }
    }

    fn incoming(registry: &Arc<Registry>) -> IncomingBatch {
        IncomingBatch {
            registry: Arc::clone(registry),
            resources: Vec::new(),
            pinned: Vec::new(),
        }
    }

    fn exit(owner: &str, session: u64, attachment: u64) -> io::Result<ExitLeaseId> {
        ExitLeaseId::new(
            owner.into(),
            ExitSessionId::new(session)?,
            ExitAttachmentId::new(attachment)?,
        )
    }

    fn awaiting() -> io::Result<(Arc<Registry>, TunRequest, UnixStream)> {
        let (registry, registered, mut peer) = request()?;
        let sent = registered.send(b"request")?;
        reply(&mut peer, &Ok(()))?;
        Ok((registry, sent.reply()?, peer))
    }

    fn deliver(peer: &UnixStream, domain: u8) -> io::Result<()> {
        super::super::send_fd(peer, domain, File::open("/dev/null")?.as_fd())
    }

    fn request() -> io::Result<(Arc<Registry>, TunRequest, UnixStream)> {
        let registry = Arc::new(Registry::default());
        let (stream, peer) = UnixStream::pair()?;
        let request = registry.register(stream, None)?;
        Ok((registry, request, peer))
    }

    fn reply(peer: &mut UnixStream, result: &Result<(), String>) -> io::Result<()> {
        assert_eq!(super::super::read(peer)?, b"request");
        write(peer, &crate::wire::encode(result))
    }

    fn counts(registry: &Registry) -> (usize, [usize; 3]) {
        let held = registry.lock();
        let mut kinds = [0; 3];
        for resource in &held.retained {
            kinds[usize::from(resource.kind.tag()) - 1] += 1;
        }
        (held.pending.len(), kinds)
    }

    #[test]
    fn an_incomplete_keep_batch_retains_every_received_file() -> io::Result<()> {
        let registry = Arc::new(Registry::default());
        let mut stage = incoming(&registry);
        stage.push(RetentionKind::Tun, File::open("/dev/null")?.into());
        stage.push(RetentionKind::Claim, File::open("/dev/null")?.into());
        assert_eq!(counts(&registry), (0, [0, 0, 0]));
        drop(stage);
        assert_eq!(counts(&registry), (0, [1, 0, 1]));
        let mut stage = incoming(&registry);
        stage.push(RetentionKind::Claim, File::open("/dev/null")?.into());
        drop(stage);
        assert_eq!(counts(&registry), (0, [1, 0, 2]));
        Ok(())
    }

    #[test]
    fn freeze_abandonment_and_late_retirement_interleavings() -> io::Result<()> {
        for phase in 0..3 {
            for freeze_first in [false, true] {
                let (registry, first, _peer) = request()?;
                let (stream, _other_peer) = UnixStream::pair()?;
                let second = registry.register(stream, None)?;
                let id = first.registration.id;
                {
                    let mut held = registry.lock();
                    if phase >= 1 {
                        held.entry(id)?.written = true;
                    }
                }
                if freeze_first {
                    registry.freeze();
                    drop(first);
                } else {
                    drop(first);
                    registry.freeze();
                }
                registry.abort(id);
                drop(second);
                registry.freeze();
                assert_eq!(
                    counts(&registry),
                    (0, [0, 1 + usize::from(freeze_first || phase != 0), 0])
                );
            }
        }
        Ok(())
    }

    #[test]
    fn successful_request_retires_registration_before_delivery() -> io::Result<()> {
        let (registry, awaiting, peer) = awaiting()?;
        deliver(&peer, super::super::TUN)?;
        let delivered = awaiting.receive()?;
        assert_eq!(counts(&registry), (0, [1, 0, 0]));
        drop(delivered);
        registry.freeze();
        assert_eq!(counts(&registry), (0, [1, 0, 0]));
        Ok(())
    }

    #[test]
    fn tagged_delivery_keeps_the_validated_identity() -> io::Result<()> {
        let registry = Arc::new(Registry::default());
        let (stream, mut peer) = UnixStream::pair()?;
        let id = exit("delivery-test tailnet 7", 1, 3)?;
        let request = registry.register(stream, Some(id.clone()))?;
        let sent = request.send(b"request")?;
        reply(&mut peer, &Ok(()))?;
        let awaiting = sent.reply()?;
        let file = File::open("/dev/null")?;
        super::super::send_fd(&peer, super::super::TUN, file.as_fd())?;
        let delivered = awaiting.receive()?;
        assert_eq!(counts(&registry), (0, [1, 0, 0]));
        assert_eq!(registry.snapshot().exit_tags(), [Some(id.clone())]);
        drop(delivered);
        registry.release_exit(&id)?;
        assert_eq!(counts(&registry), (0, [0, 0, 0]));
        Ok(())
    }

    #[test]
    fn explicit_refusal_aborts_without_escrow() -> io::Result<()> {
        let (registry, registered, mut peer) = request()?;
        let sent = registered.send(b"request")?;
        reply(&mut peer, &Err("refused".into()))?;
        assert!(sent.reply().is_err());
        assert_eq!(counts(&registry), (0, [0, 0, 0]));
        Ok(())
    }

    #[test]
    fn write_failure_aborts_but_decode_and_receive_errors_keep_escrow() -> io::Result<()> {
        let (registry, registered, _peer) = request()?;
        assert!(
            registered
                .send(&vec![0; super::super::MAX_FRAME + 1])
                .is_err()
        );
        assert_eq!(counts(&registry), (0, [0, 0, 0]));

        let (registry, registered, mut peer) = request()?;
        let sent = registered.send(b"request")?;
        assert_eq!(super::super::read(&mut peer)?, b"request");
        write(&mut peer, &[255])?;
        assert!(sent.reply().is_err());
        assert_eq!(counts(&registry), (0, [0, 1, 0]));

        let (registry, awaiting, peer) = awaiting()?;
        drop(peer);
        assert!(awaiting.receive().is_err());
        assert_eq!(counts(&registry), (0, [0, 1, 0]));
        Ok(())
    }

    #[test]
    fn tagged_clone_failure_can_release_retention_and_retry() -> io::Result<()> {
        let registry = Arc::new(Registry::default());
        let (stream, mut peer) = UnixStream::pair()?;
        let id = exit("opkgtun7", 1, 3)?;
        let sent = registry
            .register(stream, Some(id.clone()))?
            .send(b"request")?;
        reply(&mut peer, &Ok(()))?;
        let awaiting = sent.reply()?;
        deliver(&peer, super::super::TUN)?;
        let error = awaiting
            .receive_with(|_| Err(rustix::io::Errno::MFILE.into()))
            .unwrap_err();
        assert_eq!(
            error.raw_os_error(),
            Some(rustix::io::Errno::MFILE.raw_os_error())
        );
        assert_eq!(counts(&registry), (0, [1, 0, 0]));
        registry.release_exit(&id)?;
        assert_eq!(counts(&registry), (0, [0, 0, 0]));
        let retry = exit("opkgtun7", 1, 4)?;
        registry.acquire_exit(retry, || File::open("/dev/null"))?;
        Ok(())
    }

    #[test]
    fn a_foreign_domain_is_rejected_without_losing_its_received_rights() -> io::Result<()> {
        let (registry, awaiting, peer) = awaiting()?;
        deliver(&peer, 99)?;
        assert!(awaiting.receive().is_err());
        assert_eq!(counts(&registry), (0, [0, 1, 1]));
        Ok(())
    }

    #[test]
    fn freeze_and_descriptor_delivery_have_one_retention_owner() -> io::Result<()> {
        for _ in 0..32 {
            let (registry, awaiting, peer) = awaiting()?;
            deliver(&peer, super::super::TUN)?;
            std::thread::scope(|scope| {
                let delivery = scope.spawn(|| awaiting.receive());
                registry.freeze();
                let _ = delivery.join().unwrap();
            });
            let (pending, kinds) = counts(&registry);
            assert_eq!(pending, 0);
            assert_eq!(kinds[0] + kinds[1], 1);
            assert_eq!(kinds[2], 0);
        }
        Ok(())
    }

    #[test]
    fn snapshots_pin_resources_after_the_registry_is_released() -> io::Result<()> {
        let registry = Registry::default();
        registry.lock().retained.push(Resource::new(
            RetentionKind::Claim,
            None,
            File::open("/dev/null")?,
        ));
        let snapshot = registry.snapshot();
        drop(registry);
        let (kind, fd) = snapshot
            .descriptors()
            .next()
            .ok_or(io::ErrorKind::NotFound)?;
        assert_eq!(kind, RetentionKind::Claim);
        rustix::io::fcntl_getfd(fd)?;
        Ok(())
    }
}
