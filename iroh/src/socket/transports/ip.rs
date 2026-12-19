use std::{
    collections::{HashMap, HashSet},
    io,
    net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4, SocketAddrV6},
    num::NonZeroUsize,
    pin::Pin,
    sync::{
        Arc, Mutex, RwLock,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    task::{Context, Poll},
    time::{Duration, Instant},
};

use futures_util::task::AtomicWaker;
use ipnet::{Ipv4Net, Ipv6Net};
use n0_watcher::Watchable;
use netwatch::{UdpSender, UdpSocket};
use pin_project::pin_project;
use tokio::io::Interest;
use tracing::{debug, info, trace, warn};

use super::{RecvInfo, Transmit};
use crate::metrics::{EndpointMetrics, SocketMetrics};

const MAX_PUNCHED_SOCKETS: usize = 32;
const MAX_PROBE_ECHO_REGISTRATIONS: usize = 32;
const MAX_ECHOES_PER_NONCE: usize = 16;
const MAX_RECV_RETRIES_PER_POLL: usize = 8;
const PUNCHED_SOCKET_BUF_BYTES: usize = 2 * 1024 * 1024;

/// 4-byte non-QUIC UDP probe request magic (`0x00` fixed bit = 0 per RFC 7983 / RFC 9000).
pub const UDP_PROBE_MAGIC_REQ: [u8; 4] = [0x00, b'Q', b'P', b'B'];
/// 4-byte non-QUIC UDP probe reply magic echoed by an `iroh` endpoint's IP transport.
pub const UDP_PROBE_MAGIC_ACK: [u8; 4] = [0x00, b'Q', b'P', b'A'];
/// Exact byte length of a probe request/reply datagram (`4 magic + 16 nonce + 2 tag`).
pub const UDP_PROBE_LEN: usize = 22;

#[cfg(windows)]
fn is_windows_netreset(err: &io::Error) -> bool {
    const WSAENETRESET: i32 = 10052;
    err.raw_os_error() == Some(WSAENETRESET)
}

#[cfg(not(windows))]
fn is_windows_netreset(_err: &io::Error) -> bool {
    false
}

fn is_transient_udp_recv_error(err: &io::Error) -> bool {
    matches!(
        err.kind(),
        io::ErrorKind::ConnectionReset | io::ErrorKind::Interrupted
    ) || noq_udp::is_msg_size_err(err)
        || is_windows_netreset(err)
}

/// Thread-safe map of `(probe_tag -> observed_peer_addr)` recorded for an active
/// UDP probe echo registration.
#[derive(Debug, Clone, Default)]
pub struct UdpProbeEchoHits {
    hits: Arc<Mutex<HashMap<u16, SocketAddr>>>,
}

impl UdpProbeEchoHits {
    /// Returns the observed source address for a specific probe `tag`, if seen.
    pub fn lookup(&self, tag: u16) -> Option<SocketAddr> {
        let guard = self.hits.lock().expect("probe echo hits lock poisoned");
        guard.get(&tag).copied()
    }

    /// Returns any observed source address (useful when only a single hit is expected).
    pub fn first(&self) -> Option<SocketAddr> {
        let guard = self.hits.lock().expect("probe echo hits lock poisoned");
        guard.values().next().copied()
    }

    fn record(&self, tag: u16, src: SocketAddr) {
        let mut guard = self.hits.lock().expect("probe echo hits lock poisoned");
        if guard.len() < MAX_ECHOES_PER_NONCE {
            guard.entry(tag).or_insert(src);
        }
    }
}

#[derive(Debug)]
struct PunchedSocketEntry {
    socket: tokio::net::UdpSocket,
    udp_state: noq_udp::UdpSocketState,
    remote: SocketAddr,
    token: u64,
}

#[derive(Debug)]
struct ProbeEchoEntry {
    expires_at: Instant,
    expected_src_ip: Option<Ipv4Addr>,
    remaining_echoes: usize,
    hits: UdpProbeEchoHits,
}

/// Shared state for per-remote punched UDP sockets and short-lived authenticated
/// UDP holepunch probe echoes.
///
/// Both maps are guarded by lock-free atomic counters so normal traffic incurs
/// zero lock overhead when no punched sockets or active probe echoes exist.
#[derive(Debug)]
pub(crate) struct PunchedUdpState {
    sockets: RwLock<HashMap<SocketAddr, Arc<PunchedSocketEntry>>>,
    snapshot: RwLock<Arc<[Arc<PunchedSocketEntry>]>>,
    cleared_remotes: RwLock<HashSet<SocketAddr>>,
    socket_count: AtomicUsize,
    snapshot_gen: AtomicU64,
    next_token: AtomicU64,
    recv_cursor: AtomicUsize,
    recv_waker: AtomicWaker,
    probe_echoes: RwLock<HashMap<[u8; 16], ProbeEchoEntry>>,
    probe_count: AtomicUsize,
    metrics: Arc<SocketMetrics>,
}

impl PunchedUdpState {
    pub(crate) fn new(metrics: Arc<SocketMetrics>) -> Self {
        Self {
            sockets: RwLock::new(HashMap::new()),
            snapshot: RwLock::new(Arc::from([])),
            cleared_remotes: RwLock::new(HashSet::new()),
            socket_count: AtomicUsize::new(0),
            snapshot_gen: AtomicU64::new(0),
            next_token: AtomicU64::new(0),
            recv_cursor: AtomicUsize::new(0),
            recv_waker: AtomicWaker::new(),
            probe_echoes: RwLock::new(HashMap::new()),
            probe_count: AtomicUsize::new(0),
            metrics,
        }
    }

    #[inline]
    pub(crate) fn canonical(addr: SocketAddr) -> SocketAddr {
        SocketAddr::new(addr.ip().to_canonical(), addr.port())
    }

    #[inline]
    pub(crate) fn has_sockets(&self) -> bool {
        self.socket_count.load(Ordering::Acquire) > 0
    }

    #[inline]
    fn has_probe_echoes(&self) -> bool {
        self.probe_count.load(Ordering::Acquire) > 0
    }

    fn rebuild_snapshot(&self, map: &HashMap<SocketAddr, Arc<PunchedSocketEntry>>) {
        let entries: Vec<Arc<PunchedSocketEntry>> = map.values().cloned().collect();
        *self
            .snapshot
            .write()
            .expect("punched snapshot lock poisoned") = Arc::from(entries);
        self.snapshot_gen.fetch_add(1, Ordering::SeqCst);
    }

    pub(crate) fn attach_socket(
        &self,
        remote: SocketAddr,
        socket: std::net::UdpSocket,
    ) -> io::Result<u64> {
        let remote = Self::canonical(remote);
        socket.set_nonblocking(true)?;
        let async_sock = tokio::net::UdpSocket::from_std(socket)?;
        let udp_state = noq_udp::UdpSocketState::new((&async_sock).into())?;
        let _ = udp_state.set_send_buffer_size((&async_sock).into(), PUNCHED_SOCKET_BUF_BYTES);
        let _ = udp_state.set_recv_buffer_size((&async_sock).into(), PUNCHED_SOCKET_BUF_BYTES);

        let token = {
            let mut map = self.sockets.write().expect("punched sockets lock poisoned");
            if !map.contains_key(&remote) && map.len() >= MAX_PUNCHED_SOCKETS {
                warn!(
                    %remote,
                    limit = MAX_PUNCHED_SOCKETS,
                    "punched UDP socket table full; rejecting new attachment"
                );
                return Err(io::Error::other(format!(
                    "punched UDP socket table full (limit {MAX_PUNCHED_SOCKETS})"
                )));
            }
            let token = self.next_token.fetch_add(1, Ordering::Relaxed) + 1;
            let entry = Arc::new(PunchedSocketEntry {
                socket: async_sock,
                udp_state,
                remote,
                token,
            });
            map.insert(remote, entry);
            self.rebuild_snapshot(&map);
            self.socket_count.store(map.len(), Ordering::SeqCst);
            token
        };
        {
            let mut cleared = self
                .cleared_remotes
                .write()
                .expect("cleared remotes lock poisoned");
            cleared.remove(&remote);
        }

        self.recv_waker.wake();
        debug!(%remote, token, "attached punched UDP socket");
        Ok(token)
    }

    pub(crate) fn detach_socket(&self, remote: SocketAddr, token: u64) -> bool {
        let remote = Self::canonical(remote);
        let mut map = self.sockets.write().expect("punched sockets lock poisoned");
        let should_remove = map.get(&remote).is_some_and(|entry| entry.token == token);
        if should_remove {
            map.remove(&remote);
            self.rebuild_snapshot(&map);
            self.socket_count.store(map.len(), Ordering::SeqCst);
            debug!(%remote, token, "detached punched UDP socket");
            true
        } else {
            false
        }
    }

    pub(crate) fn clear_sockets(&self) {
        let cleared_keys: Vec<SocketAddr> = {
            let mut map = self.sockets.write().expect("punched sockets lock poisoned");
            if map.is_empty() {
                return;
            }
            let keys: Vec<SocketAddr> = map.keys().copied().collect();
            map.clear();
            self.rebuild_snapshot(&map);
            self.socket_count.store(0, Ordering::SeqCst);
            keys
        };
        {
            let mut cleared = self
                .cleared_remotes
                .write()
                .expect("cleared remotes lock poisoned");
            cleared.extend(cleared_keys.iter().copied());
        }
        debug!(
            count = cleared_keys.len(),
            "cleared all punched UDP sockets"
        );
    }

    /// Takes the set of remote addresses whose punched sockets were cleared by a
    /// recent `rebind()` so `NetworkChangeHint` can immediately mark those QUIC
    /// paths unrecoverable instead of blackholing until idle timeout.
    pub(crate) fn take_cleared_remotes(&self) -> HashSet<SocketAddr> {
        let mut cleared = self
            .cleared_remotes
            .write()
            .expect("cleared remotes lock poisoned");
        std::mem::take(&mut *cleared)
    }

    pub(crate) fn register_probe_echo(
        &self,
        nonce: [u8; 16],
        ttl: Duration,
        expected_src_ip: Option<Ipv4Addr>,
    ) -> UdpProbeEchoHits {
        let hits = UdpProbeEchoHits::default();
        let now = Instant::now();
        let expires_at = now + ttl;

        let mut map = self
            .probe_echoes
            .write()
            .expect("probe echoes lock poisoned");
        map.retain(|_, entry| entry.expires_at > now);
        if !map.contains_key(&nonce)
            && map.len() >= MAX_PROBE_ECHO_REGISTRATIONS
            && let Some(earliest_key) = map
                .iter()
                .min_by_key(|(_, entry)| entry.expires_at)
                .map(|(key, _)| *key)
        {
            map.remove(&earliest_key);
        }
        map.insert(
            nonce,
            ProbeEchoEntry {
                expires_at,
                expected_src_ip,
                remaining_echoes: MAX_ECHOES_PER_NONCE,
                hits: hits.clone(),
            },
        );
        self.probe_count.store(map.len(), Ordering::Release);
        hits
    }

    pub(crate) fn unregister_probe_echo(&self, nonce: &[u8; 16]) {
        let mut map = self
            .probe_echoes
            .write()
            .expect("probe echoes lock poisoned");
        if map.remove(nonce).is_some() {
            self.probe_count.store(map.len(), Ordering::Release);
        }
    }

    fn try_handle_probe_packet(&self, src: SocketAddr, data: &[u8]) -> Option<[u8; UDP_PROBE_LEN]> {
        if !self.has_probe_echoes() {
            return None;
        }
        if data.len() != UDP_PROBE_LEN || data[..4] != UDP_PROBE_MAGIC_REQ {
            return None;
        }
        let nonce: [u8; 16] = data[4..20].try_into().ok()?;
        let tag = u16::from_be_bytes([data[20], data[21]]);
        let now = Instant::now();

        let mut map = self
            .probe_echoes
            .write()
            .expect("probe echoes lock poisoned");
        let entry = map.get_mut(&nonce)?;
        if entry.expires_at <= now || entry.remaining_echoes == 0 {
            map.remove(&nonce);
            self.probe_count.store(map.len(), Ordering::Release);
            return None;
        }
        if let Some(expected_ip) = entry.expected_src_ip
            && src.ip().to_canonical() != IpAddr::V4(expected_ip)
        {
            return None;
        }
        entry.remaining_echoes -= 1;
        entry.hits.record(tag, src);

        let mut ack = [0u8; UDP_PROBE_LEN];
        ack[..4].copy_from_slice(&UDP_PROBE_MAGIC_ACK);
        ack[4..22].copy_from_slice(&data[4..22]);
        Some(ack)
    }

    fn entry_for(&self, canonical_dst: SocketAddr) -> Option<Arc<PunchedSocketEntry>> {
        if self.socket_count.load(Ordering::Acquire) == 0 {
            return None;
        }
        let map = self.sockets.read().expect("punched sockets lock poisoned");
        map.get(&canonical_dst).cloned()
    }

    fn poll_send_punched(
        &self,
        cx: &mut Context<'_>,
        dst: SocketAddr,
        transmit: &Transmit<'_>,
    ) -> Option<Poll<io::Result<()>>> {
        if self.socket_count.load(Ordering::Acquire) == 0 {
            return None;
        }
        let canonical_dst = Self::canonical(dst);
        let entry = self.entry_for(canonical_dst)?;
        let noq_tx = noq_udp::Transmit {
            destination: canonical_dst,
            ecn: transmit.ecn,
            contents: transmit.contents,
            segment_size: transmit.segment_size,
            src_ip: None,
        };
        let total_bytes = transmit.contents.len() as u64;

        loop {
            match entry.socket.try_io(Interest::WRITABLE, || {
                entry.udp_state.try_send((&entry.socket).into(), &noq_tx)
            }) {
                Ok(()) => {
                    match canonical_dst {
                        SocketAddr::V4(_) => {
                            self.metrics.send_ipv4.inc_by(total_bytes);
                        }
                        SocketAddr::V6(_) => {
                            self.metrics.send_ipv6.inc_by(total_bytes);
                        }
                    }
                    return Some(Poll::Ready(Ok(())));
                }
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                    match entry.socket.poll_send_ready(cx) {
                        Poll::Pending => return Some(Poll::Pending),
                        Poll::Ready(Ok(())) => continue,
                        Poll::Ready(Err(err)) => {
                            debug!(%canonical_dst, "punched UDP poll_send_ready error: {err:#}");
                            return Some(Poll::Ready(Ok(())));
                        }
                    }
                }
                Err(err) if noq_udp::is_msg_size_err(&err) => {
                    // Expected for DPLPMTUD probes exceeding path MTU; drop cleanly.
                    return Some(Poll::Ready(Ok(())));
                }
                Err(err) => {
                    debug!(%canonical_dst, "punched UDP send error: {err:#}");
                    return Some(Poll::Ready(Ok(())));
                }
            }
        }
    }

    fn poll_recv_punched(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [io::IoSliceMut<'_>],
        metas: &mut [noq_udp::RecvMeta],
        recv_infos: &mut [RecvInfo],
    ) -> Poll<io::Result<usize>> {
        assert_eq!(bufs.len(), metas.len(), "non matching bufs & metas");
        assert!(
            recv_infos.len() >= bufs.len(),
            "recv_infos smaller than bufs"
        );
        if bufs.is_empty() {
            return Poll::Pending;
        }

        if self.socket_count.load(Ordering::Acquire) == 0 {
            self.recv_waker.register(cx.waker());
            if self.socket_count.load(Ordering::SeqCst) == 0 {
                return Poll::Pending;
            }
        }

        let gen_before = self.snapshot_gen.load(Ordering::SeqCst);
        let snapshot = self
            .snapshot
            .read()
            .expect("punched snapshot lock poisoned")
            .clone();
        if snapshot.is_empty() {
            self.recv_waker.register(cx.waker());
            if self.socket_count.load(Ordering::SeqCst) == 0 {
                return Poll::Pending;
            }
            return Poll::Ready(Ok(0));
        }

        let mut drained_budget = false;
        let start = self.recv_cursor.fetch_add(1, Ordering::Relaxed) % snapshot.len();
        for offset in 0..snapshot.len() {
            let entry = &snapshot[(start + offset) % snapshot.len()];
            let mut hit_pending = false;
            for _ in 0..MAX_RECV_RETRIES_PER_POLL {
                match entry.socket.poll_recv_ready(cx) {
                    Poll::Pending => {
                        hit_pending = true;
                        break;
                    }
                    Poll::Ready(Err(err)) if is_transient_udp_recv_error(&err) => continue,
                    Poll::Ready(Err(err)) => {
                        debug!(remote = %entry.remote, "punched UDP poll_recv_ready error: {err:#}");
                        hit_pending = true;
                        break;
                    }
                    Poll::Ready(Ok(())) => {}
                }

                match entry.socket.try_io(Interest::READABLE, || {
                    entry.udp_state.recv((&entry.socket).into(), bufs, metas)
                }) {
                    Err(err) if err.kind() == io::ErrorKind::WouldBlock => continue,
                    Err(err) if is_transient_udp_recv_error(&err) => {
                        trace!(remote = %entry.remote, "ignoring transient UDP recv error: {err:#}");
                        continue;
                    }
                    Err(err) => {
                        debug!(remote = %entry.remote, "punched UDP recv error: {err:#}");
                        hit_pending = true;
                        break;
                    }
                    Ok(n) => {
                        let mut out = 0usize;
                        for j in 0..n {
                            let canonical = Self::canonical(metas[j].addr);
                            if canonical != entry.remote {
                                trace!(
                                    expected = %entry.remote,
                                    got = %canonical,
                                    "dropping unexpected source on punched UDP socket"
                                );
                                continue;
                            }
                            let len = metas[j].len;
                            if out != j {
                                let (head, tail) = bufs.split_at_mut(j);
                                head[out][..len].copy_from_slice(&tail[0][..len]);
                                metas[out] = metas[j];
                            }
                            if metas[out].addr.is_ipv4() {
                                let v6_ip = match metas[out].addr.ip() {
                                    IpAddr::V4(v4) => v4.to_ipv6_mapped(),
                                    IpAddr::V6(v6) => v6,
                                };
                                metas[out].addr =
                                    SocketAddr::new(v6_ip.into(), metas[out].addr.port());
                            }
                            recv_infos[out] = RecvInfo::from_addr(canonical.into());
                            out += 1;
                        }
                        if out > 0 {
                            return Poll::Ready(Ok(out));
                        }
                    }
                }
            }
            if !hit_pending {
                drained_budget = true;
            }
        }

        // Re-register waker before sleeping and re-check snapshot_gen to prevent
        // lost wakeups when another socket is attached concurrently. Also re-poll
        // when the per-poll drain budget was exhausted on a still-readable socket.
        self.recv_waker.register(cx.waker());
        if drained_budget || self.snapshot_gen.load(Ordering::SeqCst) != gen_before {
            return Poll::Ready(Ok(0));
        }
        Poll::Pending
    }
}

#[derive(Debug)]
pub(crate) struct IpTransport {
    config: Config,
    socket: Arc<UdpSocket>,
    local_addr: Watchable<SocketAddr>,
    metrics: Arc<SocketMetrics>,
    punched: Arc<PunchedUdpState>,
}

impl std::fmt::Display for IpTransport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let version = if self.config.is_ipv4() { "v4" } else { "v6" };
        write!(f, "IpTransport({version})")
    }
}

/// IP transport configuration
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub(crate) enum Config {
    /// General IPv4 binding
    V4 {
        /// The IP address to bind on
        ip_net: Ipv4Net,
        /// The port to bind on
        port: u16,
        /// Is binding mandatory?
        is_required: bool,
        /// Is this a default route?
        is_default: bool,
    },
    /// General IPv6 binding
    V6 {
        /// The IP address to bind on
        ip_net: Ipv6Net,
        /// The scope id.
        scope_id: u32,
        /// The port to bind on
        port: u16,
        /// Is binding mandatory?
        is_required: bool,
        /// Is this a default route?
        is_default: bool,
    },
}

impl Config {
    /// Is this a v4 config.
    pub(crate) fn is_ipv4(&self) -> bool {
        matches!(self,  | Self::V4 { .. })
    }

    /// Is this a v6 config.
    pub(crate) fn is_ipv6(&self) -> bool {
        matches!(self, | Self::V6 { .. })
    }

    /// Returns the prefix len for the address.
    pub(crate) fn prefix_len(&self) -> u8 {
        match self {
            Self::V4 { ip_net, .. } => ip_net.prefix_len(),
            Self::V6 { ip_net, .. } => ip_net.prefix_len(),
        }
    }

    /// Is this a default config?
    pub(crate) fn is_default(&self) -> bool {
        match self {
            Self::V4 { is_default, .. } => *is_default,
            Self::V6 { is_default, .. } => *is_default,
        }
    }

    /// Is this required to bind.
    pub(crate) fn is_required(&self) -> bool {
        match self {
            Self::V4 { is_required, .. } => *is_required,
            Self::V6 { is_required, .. } => *is_required,
        }
    }

    pub(crate) fn is_valid_default_addr(&self, src: Option<IpAddr>, dst: SocketAddr) -> bool {
        match src {
            Some(src) => match (self, src) {
                (Self::V4 { is_default, .. }, IpAddr::V4(_)) => *is_default,
                (Self::V6 { is_default, .. }, IpAddr::V6(_)) => *is_default,
                _ => false,
            },
            None => match (self, dst) {
                (Self::V4 { is_default, .. }, SocketAddr::V4(_)) => *is_default,
                (Self::V6 { is_default, .. }, SocketAddr::V6(_)) => *is_default,
                _ => false,
            },
        }
    }

    /// Does this configuration match to send to the given `src` and `dst` address.
    pub(crate) fn is_valid_send_addr(&self, src: Option<IpAddr>, dst: SocketAddr) -> bool {
        match src {
            Some(src) => match (self, src) {
                (Self::V4 { ip_net, .. }, IpAddr::V4(src)) => {
                    ip_net.addr().is_unspecified() || ip_net.addr() == src
                }
                (Self::V6 { ip_net, .. }, IpAddr::V6(src)) => {
                    ip_net.addr().is_unspecified() || ip_net.addr() == src
                }
                _ => false,
            },
            None => {
                match (self, dst) {
                    (Self::V4 { ip_net, .. }, SocketAddr::V4(dst_v4)) => {
                        ip_net.contains(dst_v4.ip())
                    }
                    (
                        Self::V6 {
                            ip_net, scope_id, ..
                        },
                        SocketAddr::V6(dst_v6),
                    ) => {
                        if ip_net.contains(dst_v6.ip()) {
                            return true;
                        }
                        if dst_v6.ip().is_unicast_link_local() {
                            // If we have a link local interface, use the scope id
                            if *scope_id == dst_v6.scope_id() {
                                return true;
                            }
                        }
                        false
                    }
                    _ => false,
                }
            }
        }
    }
}

impl From<Config> for SocketAddr {
    fn from(value: Config) -> Self {
        match value {
            Config::V4 { ip_net, port, .. } => {
                SocketAddr::V4(SocketAddrV4::new(ip_net.addr(), port))
            }
            Config::V6 {
                ip_net,
                scope_id,
                port,
                ..
            } => SocketAddr::V6(SocketAddrV6::new(ip_net.addr(), port, 0, scope_id)),
        }
    }
}

impl IpTransport {
    pub(crate) fn bind(
        config: Config,
        metrics: Arc<SocketMetrics>,
        punched: Arc<PunchedUdpState>,
    ) -> io::Result<Self> {
        let addr: SocketAddr = config.into();
        debug!(?addr, "binding");
        let socket = netwatch::UdpSocket::bind_full(addr).inspect_err(|err| {
            debug!(%addr, "failed to bind: {err:#}");
        })?;
        let local_addr = socket.local_addr()?;
        debug!(%addr, %local_addr, "successfully bound");
        // Currently gets updated on manual rebind
        // TODO: update when UdpSocket under the hood rebinds automatically
        let local_addr = Watchable::new(local_addr);

        Ok(Self {
            config,
            socket: Arc::new(socket),
            local_addr,
            metrics,
            punched,
        })
    }

    /// NOTE: Receiving on a closed socket will return [`Poll::Pending`] indefinitely.
    pub(super) fn poll_recv(
        &mut self,
        cx: &mut Context,
        bufs: &mut [io::IoSliceMut<'_>],
        metas: &mut [noq_udp::RecvMeta],
        recv_infos: &mut [RecvInfo],
    ) -> Poll<io::Result<usize>> {
        assert_eq!(bufs.len(), metas.len(), "non matching bufs & metas");
        assert_eq!(
            bufs.len(),
            recv_infos.len(),
            "non matching bufs & recv_infos"
        );
        match self.socket.poll_recv_noq(cx, bufs, metas) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(n)) => {
                for i in 0..n {
                    let meta = &mut metas[i];
                    let recv_info = &mut recv_infos[i];
                    if meta.addr.is_ipv4() {
                        // The AsyncUdpSocket is an AF_INET6 socket and needs to show this
                        // as coming from an IPv4-mapped IPv6 addresses, since Noq will
                        // use those when sending on an INET6 socket.
                        let v6_ip = match meta.addr.ip() {
                            IpAddr::V4(ipv4_addr) => ipv4_addr.to_ipv6_mapped(),
                            IpAddr::V6(ipv6_addr) => ipv6_addr,
                        };
                        meta.addr = SocketAddr::new(v6_ip.into(), meta.addr.port());
                    }
                    // The transport addresses are internal to iroh and we always want those
                    // to remain the canonical address.
                    let canonical =
                        SocketAddr::new(meta.addr.ip().to_canonical(), meta.addr.port());
                    *recv_info = RecvInfo::from_addr(canonical.into());

                    if self.punched.has_probe_echoes() && meta.len >= UDP_PROBE_LEN {
                        let step = if meta.stride > 0 && meta.stride < meta.len {
                            meta.stride
                        } else {
                            meta.len
                        };
                        let mut offset = 0usize;
                        while offset < meta.len {
                            let seg_end = (offset + step).min(meta.len);
                            let seg = &bufs[i][offset..seg_end];
                            if let Some(ack) = self.punched.try_handle_probe_packet(canonical, seg)
                            {
                                let _ = self.socket.try_send_noq(&noq_udp::Transmit {
                                    destination: canonical,
                                    ecn: None,
                                    contents: &ack,
                                    segment_size: None,
                                    src_ip: meta.dst_ip,
                                });
                            }
                            offset = seg_end;
                        }
                    }
                }
                Poll::Ready(Ok(n))
            }
            Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
        }
    }

    pub(super) fn local_addr_watch(&self) -> n0_watcher::Direct<SocketAddr> {
        self.local_addr.watch()
    }

    pub(super) fn max_receive_segments(&self) -> NonZeroUsize {
        self.socket.gro_segments()
    }

    pub(super) fn may_fragment(&self) -> bool {
        self.socket.may_fragment()
    }

    pub(crate) fn bind_addr(&self) -> SocketAddr {
        self.config.into()
    }

    pub(super) fn create_network_change_sender(&self) -> IpNetworkChangeSender {
        IpNetworkChangeSender {
            socket: self.socket.clone(),
            local_addr: self.local_addr.clone(),
        }
    }

    pub(super) fn create_sender(&self) -> IpSender {
        let sender = self.socket.clone().create_sender();
        IpSender {
            config: self.config,
            sender,
            metrics: self.metrics.clone(),
        }
    }
}

#[derive(Debug)]
pub(super) struct IpNetworkChangeSender {
    socket: Arc<UdpSocket>,
    local_addr: Watchable<SocketAddr>,
}

impl IpNetworkChangeSender {
    pub(super) fn rebind(&self) -> io::Result<()> {
        let old_addr = self.local_addr.get();
        self.socket.rebind()?;
        let addr = self.socket.local_addr()?;
        self.local_addr.set(addr).ok();
        trace!("rebound from {} to {}", old_addr, addr);

        Ok(())
    }

    pub(super) fn on_network_change(&self, _info: &crate::socket::Report) {
        // Nothing to do for now
    }
}

#[derive(Debug, Clone)]
#[pin_project]
pub(super) struct IpSender {
    config: Config,
    #[pin]
    sender: UdpSender,
    metrics: Arc<SocketMetrics>,
}

impl IpSender {
    pub(super) fn max_transmit_segments(&self) -> NonZeroUsize {
        self.sender.max_transmit_segments()
    }

    pub(super) fn is_valid_send_addr(&self, src: Option<IpAddr>, dst: &SocketAddr) -> bool {
        self.config.is_valid_send_addr(src, *dst)
    }

    pub(super) fn is_valid_default_addr(&self, src: Option<IpAddr>, dst: &SocketAddr) -> bool {
        self.config.is_valid_default_addr(src, *dst)
    }

    /// Creates a canonical socket address.
    ///
    /// We may be asked to send IPv4-mapped IPv6 addresses.  But our sockets are configured
    /// to only send their actual family.  So we need to map those back to the canonical
    /// addresses.
    #[inline]
    fn canonical_addr(addr: SocketAddr) -> SocketAddr {
        SocketAddr::new(addr.ip().to_canonical(), addr.port())
    }

    pub(super) fn poll_send(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context,
        dst: SocketAddr,
        src: Option<IpAddr>,
        transmit: &Transmit<'_>,
    ) -> Poll<io::Result<()>> {
        let total_bytes = transmit.contents.len() as u64;
        let res = Pin::new(&mut self.sender).poll_send(
            &noq_udp::Transmit {
                destination: Self::canonical_addr(dst),
                ecn: transmit.ecn,
                contents: transmit.contents,
                segment_size: transmit.segment_size,
                src_ip: src,
            },
            cx,
        );

        match res {
            Poll::Ready(Ok(res)) => {
                match dst {
                    SocketAddr::V4(_) => {
                        self.metrics.send_ipv4.inc_by(total_bytes);
                    }
                    SocketAddr::V6(_) => {
                        self.metrics.send_ipv6.inc_by(total_bytes);
                    }
                }
                Poll::Ready(Ok(res))
            }
            Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
            Poll::Pending => Poll::Pending,
        }
    }
}

#[derive(Debug, Clone)]
pub(super) struct IpTransportsSender {
    /// Stored sorted by prefix len
    v4: Vec<IpSender>,
    default_v4_index: Option<usize>,
    /// Stored sorted by prefix len
    v6: Vec<IpSender>,
    default_v6_index: Option<usize>,
    punched: Arc<PunchedUdpState>,
}

impl IpTransportsSender {
    pub(super) fn poll_send_punched(
        &self,
        cx: &mut Context<'_>,
        dst: SocketAddr,
        transmit: &Transmit<'_>,
    ) -> Option<Poll<io::Result<()>>> {
        self.punched.poll_send_punched(cx, dst, transmit)
    }

    pub(super) fn max_transmit_segments(&self) -> Option<NonZeroUsize> {
        self.v4
            .iter()
            .chain(&self.v6)
            .map(IpSender::max_transmit_segments)
            .min()
    }

    pub(super) fn v4_iter_mut(&mut self) -> impl Iterator<Item = &mut IpSender> {
        self.v4.iter_mut()
    }

    pub(super) fn v4_default_mut(&mut self) -> Option<&mut IpSender> {
        if let Some(i) = self.default_v4_index {
            return Some(&mut self.v4[i]);
        }
        None
    }

    pub(super) fn v6_iter_mut(&mut self) -> impl Iterator<Item = &mut IpSender> {
        self.v6.iter_mut()
    }

    pub(super) fn v6_default_mut(&mut self) -> Option<&mut IpSender> {
        if let Some(i) = self.default_v6_index {
            return Some(&mut self.v6[i]);
        }
        None
    }
}

#[derive(Debug)]
pub(super) struct IpTransports {
    v4: Vec<IpTransport>,
    default_v4_index: Option<usize>,
    v6: Vec<IpTransport>,
    default_v6_index: Option<usize>,
    punched: Arc<PunchedUdpState>,
}

impl IpTransports {
    pub(super) fn create_sender(&self) -> IpTransportsSender {
        let ip_v4 = self.v4.iter().map(|t| t.create_sender()).collect();
        let ip_v6 = self.v6.iter().map(|t| t.create_sender()).collect();

        IpTransportsSender {
            v4: ip_v4,
            default_v4_index: self.default_v4_index,
            v6: ip_v6,
            default_v6_index: self.default_v6_index,
            punched: self.punched.clone(),
        }
    }

    pub(super) fn punched_udp(&self) -> Arc<PunchedUdpState> {
        self.punched.clone()
    }

    pub(super) fn default_v4_socket(&self) -> Option<Arc<UdpSocket>> {
        // `self.v4` is sorted by descending prefix length, so `0.0.0.0/0` is at the end.
        self.default_v4_index
            .and_then(|i| self.v4.get(i))
            .or_else(|| self.v4.last())
            .map(|t| t.socket.clone())
    }

    pub(super) fn has_punched_sockets(&self) -> bool {
        self.punched.has_sockets()
    }

    pub(super) fn poll_recv_punched(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [io::IoSliceMut<'_>],
        metas: &mut [noq_udp::RecvMeta],
        recv_infos: &mut [RecvInfo],
    ) -> Poll<io::Result<usize>> {
        self.punched.poll_recv_punched(cx, bufs, metas, recv_infos)
    }

    pub(super) fn iter(&self) -> impl Iterator<Item = &IpTransport> {
        self.v4.iter().chain(self.v6.iter())
    }

    pub(super) fn bind(
        configs: impl Iterator<Item = Config>,
        metrics: &EndpointMetrics,
    ) -> io::Result<Self> {
        let punched = Arc::new(PunchedUdpState::new(metrics.socket.clone()));
        let mut has_v4_default = false;
        let mut ip_v4 = Vec::new();

        let mut has_v6_default = false;
        let mut ip_v6 = Vec::new();

        for config in configs {
            match IpTransport::bind(config, metrics.socket.clone(), punched.clone()) {
                Ok(transport) => {
                    if config.is_ipv4() {
                        if config.is_default() {
                            if has_v4_default {
                                return Err(io::Error::other(
                                    "can only have a single IPv4 default transport",
                                ));
                            }
                            has_v4_default = true;
                        }
                        ip_v4.push(transport);
                    } else if config.is_ipv6() {
                        if config.is_default() {
                            if has_v6_default {
                                return Err(io::Error::other(
                                    "can only have a single IPv6 default transport",
                                ));
                            }
                            has_v6_default = true;
                        }
                        ip_v6.push(transport);
                    }
                }
                Err(err) => {
                    if config.is_required() {
                        return Err(err);
                    }
                    info!("ignoring non required bind failure: {:?}", err);
                }
            }
        }

        // Sort in descending order by prefix len
        ip_v4.sort_by_key(|i| std::cmp::Reverse(i.config.prefix_len()));
        ip_v6.sort_by_key(|i| std::cmp::Reverse(i.config.prefix_len()));

        let default_v4_index = ip_v4.iter().position(|i| i.config.is_default());
        let default_v6_index = ip_v6.iter().position(|i| i.config.is_default());

        Ok(Self {
            v4: ip_v4,
            default_v4_index,
            v6: ip_v6,
            default_v6_index,
            punched,
        })
    }

    pub(super) fn iter_mut(&mut self) -> impl Iterator<Item = &mut IpTransport> {
        self.v4.iter_mut().chain(self.v6.iter_mut())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_bind_sorting() -> n0_error::Result {
        let has_ipv6 = tokio::net::UdpSocket::bind("[::1]:0").await.is_ok();
        eprintln!("testing with ipv6? {has_ipv6}");

        let metrics = EndpointMetrics::default();
        let config = vec![
            Config::V4 {
                ip_net: Ipv4Net::new("127.0.0.1".parse().unwrap(), 8).unwrap(),
                port: 2222,
                is_required: true,
                is_default: false,
            },
            Config::V4 {
                ip_net: Ipv4Net::new("127.0.0.1".parse().unwrap(), 24).unwrap(),
                port: 1111,
                is_required: true,
                is_default: true,
            },
            Config::V4 {
                ip_net: Ipv4Net::new("127.0.0.1".parse().unwrap(), 0).unwrap(),
                port: 9999,
                is_required: true,
                is_default: false,
            },
            Config::V6 {
                ip_net: Ipv6Net::new("::1".parse().unwrap(), 4).unwrap(),
                port: 2228,
                scope_id: 0,
                is_required: has_ipv6,
                is_default: false,
            },
            Config::V6 {
                ip_net: Ipv6Net::new("::1".parse().unwrap(), 2).unwrap(),
                port: 9998,
                scope_id: 0,
                is_required: has_ipv6,
                is_default: true,
            },
            Config::V6 {
                ip_net: Ipv6Net::new("::1".parse().unwrap(), 32).unwrap(),
                port: 1118,
                scope_id: 0,
                is_required: has_ipv6,
                is_default: false,
            },
        ];

        let transports = IpTransports::bind(config.into_iter(), &metrics)?;
        assert_eq!(transports.v4[0].config.prefix_len(), 24);
        assert_eq!(transports.v4[1].config.prefix_len(), 8);
        assert_eq!(transports.v4[2].config.prefix_len(), 0);

        assert_eq!(transports.default_v4_index, Some(0));

        if has_ipv6 {
            assert_eq!(transports.v6[0].config.prefix_len(), 32);
            assert_eq!(transports.v6[1].config.prefix_len(), 4);
            assert_eq!(transports.v6[2].config.prefix_len(), 2);

            assert_eq!(transports.default_v6_index, Some(2));
        }
        Ok(())
    }

    #[tokio::test]
    async fn test_punched_probe_echo_validation() {
        let metrics = EndpointMetrics::default();
        let state = PunchedUdpState::new(metrics.socket.clone());
        let nonce = [0x42u8; 16];
        let src: SocketAddr = "203.0.113.10:45000".parse().unwrap();
        let other_src: SocketAddr = "203.0.113.99:45000".parse().unwrap();

        let mut req = [0u8; UDP_PROBE_LEN];
        req[..4].copy_from_slice(&UDP_PROBE_MAGIC_REQ);
        req[4..20].copy_from_slice(&nonce);
        req[20..22].copy_from_slice(&0x1234u16.to_be_bytes());

        // Unregistered nonce is ignored.
        assert!(state.try_handle_probe_packet(src, &req).is_none());

        let hits = state.register_probe_echo(
            nonce,
            Duration::from_secs(5),
            Some(Ipv4Addr::new(203, 0, 113, 10)),
        );
        // Wrong magic (e.g. QUIC fixed bit set) is ignored.
        let mut quic_like = req;
        quic_like[0] = 0x40;
        assert!(state.try_handle_probe_packet(src, &quic_like).is_none());

        // Mismatched source IP is ignored when expected_src_ip is set.
        assert!(state.try_handle_probe_packet(other_src, &req).is_none());
        assert_eq!(hits.lookup(0x1234), None);

        // Matching probe produces ACK with identical nonce + tag and records tag -> src.
        let ack = state
            .try_handle_probe_packet(src, &req)
            .expect("expected probe ack");
        assert_eq!(&ack[..4], &UDP_PROBE_MAGIC_ACK);
        assert_eq!(&ack[4..22], &req[4..22]);
        assert_eq!(hits.lookup(0x1234), Some(src));
        assert_eq!(hits.first(), Some(src));

        // Second tag from same IP records separately for exact ClientSprays correlation.
        let src2: SocketAddr = "203.0.113.10:45128".parse().unwrap();
        let mut req2 = req;
        req2[20..22].copy_from_slice(&0x0080u16.to_be_bytes());
        assert!(state.try_handle_probe_packet(src2, &req2).is_some());
        assert_eq!(hits.lookup(0x0080), Some(src2));
        assert_eq!(hits.lookup(0x1234), Some(src));

        // Per-nonce echo cap (MAX_ECHOES_PER_NONCE) prevents amplification.
        for _ in 0..(MAX_ECHOES_PER_NONCE - 2) {
            assert!(state.try_handle_probe_packet(src, &req).is_some());
        }
        assert!(state.try_handle_probe_packet(src, &req).is_none());

        // Explicit unregister disables echo immediately.
        let _ = state.register_probe_echo(nonce, Duration::from_secs(5), None);
        state.unregister_probe_echo(&nonce);
        assert!(state.try_handle_probe_packet(src, &req).is_none());
    }

    #[tokio::test]
    async fn test_punched_socket_gso_split_filter_cas_detach_and_recv_wakeup() -> n0_error::Result {
        let metrics = EndpointMetrics::default();
        let state = Arc::new(PunchedUdpState::new(metrics.socket.clone()));

        let peer = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
        let peer_addr = peer.local_addr()?;
        let stray = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;

        // Start a recv task BEFORE attaching the socket to verify AtomicWaker wakeup,
        // and pass a larger `recv_infos` slice (32 > 1) to ensure no slice-length panic.
        let state_recv = state.clone();
        let recv_task = tokio::spawn(async move {
            let mut raw_buf = vec![0u8; 64];
            let mut metas = [noq_udp::RecvMeta::default()];
            let mut recv_infos = std::array::from_fn::<RecvInfo, 32, _>(|_| RecvInfo::default());
            let n = std::future::poll_fn(|cx| {
                let mut slices = [io::IoSliceMut::new(&mut raw_buf)];
                state_recv.poll_recv_punched(cx, &mut slices, &mut metas, &mut recv_infos)
            })
            .await
            .expect("poll_recv_punched");
            assert_eq!(n, 1);
            (
                raw_buf[..metas[0].len].to_vec(),
                recv_infos[0].remote().clone(),
            )
        });

        // Yield once so recv_task parks on `recv_waker`.
        tokio::task::yield_now().await;

        let local_std = std::net::UdpSocket::bind("127.0.0.1:0")?;
        let local_addr = local_std.local_addr()?;
        let token1 = state.attach_socket(peer_addr, local_std)?;

        // Send a 12-byte coalesced GSO transmit (segment_size = 4 -> 3 datagrams).
        let payload = b"AAAABBBBCCCC";
        let transmit = Transmit {
            ecn: None,
            contents: payload,
            segment_size: Some(4),
        };
        std::future::poll_fn(|cx| {
            state
                .poll_send_punched(cx, peer_addr, &transmit)
                .expect("punched socket must match peer_addr")
        })
        .await?;

        let mut received_chunks = Vec::new();
        for _ in 0..3 {
            let mut buf = [0u8; 32];
            let (len, from) = peer.recv_from(&mut buf).await?;
            assert_eq!(from, local_addr);
            received_chunks.push(buf[..len].to_vec());
        }
        assert_eq!(
            received_chunks,
            vec![b"AAAA".to_vec(), b"BBBB".to_vec(), b"CCCC".to_vec()]
        );

        // Stray packet from wrong source is dropped; legitimate peer reply wakes recv_task.
        stray.send_to(b"spoofed", local_addr).await?;
        peer.send_to(b"hello-punched", local_addr).await?;
        let (data, remote) = tokio::time::timeout(Duration::from_secs(2), recv_task)
            .await
            .expect("recv_task timed out")
            .expect("recv_task panicked");
        assert_eq!(data, b"hello-punched");
        assert_eq!(remote, super::super::Addr::Ip(peer_addr));

        // Replacing the socket returns a new token; detaching with the stale token is a no-op.
        let local_std2 = std::net::UdpSocket::bind("127.0.0.1:0")?;
        let token2 = state.attach_socket(peer_addr, local_std2)?;
        assert_ne!(token1, token2);
        assert!(!state.detach_socket(peer_addr, token1));
        assert!(state.entry_for(peer_addr).is_some());

        // Detaching with the active token succeeds.
        assert!(state.detach_socket(peer_addr, token2));
        assert!(state.entry_for(peer_addr).is_none());

        // clear_sockets records cleared remotes for NetworkChangeHint recovery.
        let local_std3 = std::net::UdpSocket::bind("127.0.0.1:0")?;
        let _ = state.attach_socket(peer_addr, local_std3)?;
        state.clear_sockets();
        assert!(state.take_cleared_remotes().contains(&peer_addr));
        assert!(state.take_cleared_remotes().is_empty());
        Ok(())
    }

    #[tokio::test]
    async fn punched_udp_state_drains_stray_burst_and_wakes_on_second_attach() -> io::Result<()> {
        let metrics = Arc::new(SocketMetrics::default());
        let state = Arc::new(PunchedUdpState::new(metrics));

        // 1. Verify a stray packet burst exceeding MAX_RECV_RETRIES_PER_POLL does not stall
        //    edge-triggered readiness before a legitimate peer packet.
        let peer1 = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
        let peer1_addr = peer1.local_addr()?;
        let stray = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
        let local1 = std::net::UdpSocket::bind("127.0.0.1:0")?;
        let local1_addr = local1.local_addr()?;
        let token1 = state.attach_socket(peer1_addr, local1)?;

        for _ in 0..(MAX_RECV_RETRIES_PER_POLL + 4) {
            stray.send_to(b"spoofed", local1_addr).await?;
        }
        peer1.send_to(b"after-burst", local1_addr).await?;

        let mut raw_buf = vec![0u8; 64];
        let mut metas = [noq_udp::RecvMeta::default()];
        let mut recv_infos = [RecvInfo::default()];
        let received = tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                let n = std::future::poll_fn(|cx| {
                    let mut slices = [io::IoSliceMut::new(&mut raw_buf)];
                    state.poll_recv_punched(cx, &mut slices, &mut metas, &mut recv_infos)
                })
                .await?;
                if n > 0 {
                    break Ok::<_, io::Error>(raw_buf[..metas[0].len].to_vec());
                }
            }
        })
        .await
        .expect("timed out draining stray burst")?;
        assert_eq!(received, b"after-burst");

        // 2. With socket 1 already attached and parked, attaching socket 2 concurrently must
        //    wake the recv loop and deliver packets sent to socket 2.
        let state_recv = state.clone();
        let recv_task = tokio::spawn(async move {
            let mut buf = vec![0u8; 64];
            let mut metas = [noq_udp::RecvMeta::default()];
            let mut infos = [RecvInfo::default()];
            loop {
                let n = std::future::poll_fn(|cx| {
                    let mut slices = [io::IoSliceMut::new(&mut buf)];
                    state_recv.poll_recv_punched(cx, &mut slices, &mut metas, &mut infos)
                })
                .await?;
                if n > 0 {
                    return Ok::<_, io::Error>((
                        buf[..metas[0].len].to_vec(),
                        infos[0].remote().clone(),
                    ));
                }
            }
        });
        tokio::task::yield_now().await;

        let peer2 = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
        let peer2_addr = peer2.local_addr()?;
        let local2 = std::net::UdpSocket::bind("127.0.0.1:0")?;
        let local2_addr = local2.local_addr()?;
        let token2 = state.attach_socket(peer2_addr, local2)?;
        peer2.send_to(b"second-peer", local2_addr).await?;

        let (data, remote) = tokio::time::timeout(Duration::from_secs(2), recv_task)
            .await
            .expect("second socket recv timed out")
            .expect("recv task panicked")?;
        assert_eq!(data, b"second-peer");
        assert_eq!(remote, super::super::Addr::Ip(peer2_addr));

        assert!(state.detach_socket(peer1_addr, token1));
        assert!(state.detach_socket(peer2_addr, token2));
        Ok(())
    }

    #[tokio::test]
    async fn punched_udp_state_rejects_when_full_without_evicting_active() -> io::Result<()> {
        let metrics = Arc::new(SocketMetrics::default());
        let state = PunchedUdpState::new(metrics);
        let mut attached = Vec::new();

        for i in 0..MAX_PUNCHED_SOCKETS {
            let remote = SocketAddr::from(([198, 51, 100, 1], 20000 + i as u16));
            let sock = std::net::UdpSocket::bind("127.0.0.1:0")?;
            let tok = state.attach_socket(remote, sock)?;
            attached.push((remote, tok));
        }

        // A distinct remote beyond MAX_PUNCHED_SOCKETS must be rejected without evicting existing ones.
        let overflow_remote = SocketAddr::from(([198, 51, 100, 2], 30000));
        let overflow_sock = std::net::UdpSocket::bind("127.0.0.1:0")?;
        assert!(state.attach_socket(overflow_remote, overflow_sock).is_err());
        assert!(state.entry_for(overflow_remote).is_none());
        assert!(state.entry_for(attached[0].0).is_some());

        // Replacing an already-attached remote must still succeed when full.
        let replacement_sock = std::net::UdpSocket::bind("127.0.0.1:0")?;
        let replacement_tok = state.attach_socket(attached[0].0, replacement_sock)?;
        assert_ne!(replacement_tok, attached[0].1);
        attached[0].1 = replacement_tok;

        for (remote, tok) in attached {
            assert!(state.detach_socket(remote, tok));
        }
        assert!(!state.has_sockets());
        Ok(())
    }
}
