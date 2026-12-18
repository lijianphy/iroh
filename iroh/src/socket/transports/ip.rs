use std::{
    collections::HashMap,
    io,
    net::{IpAddr, SocketAddr, SocketAddrV4, SocketAddrV6},
    num::NonZeroUsize,
    pin::Pin,
    sync::{
        Arc, RwLock,
        atomic::{AtomicUsize, Ordering},
    },
    task::{Context, Poll},
    time::{Duration, Instant},
};

use futures_util::task::AtomicWaker;
use ipnet::{Ipv4Net, Ipv6Net};
use n0_watcher::Watchable;
use netwatch::{UdpSender, UdpSocket};
use pin_project::pin_project;
use tokio::sync::oneshot;
use tracing::{debug, info, trace};

use super::{RecvInfo, Transmit};
use crate::metrics::{EndpointMetrics, SocketMetrics};

const MAX_PUNCHED_SOCKETS: usize = 32;
const MAX_PROBE_ECHO_REGISTRATIONS: usize = 32;
const UDP_PROBE_MAGIC_REQ: [u8; 4] = [0x00, b'Q', b'P', b'B'];
const UDP_PROBE_MAGIC_ACK: [u8; 4] = [0x00, b'Q', b'P', b'A'];
const UDP_PROBE_LEN: usize = 22;

#[derive(Debug)]
struct PunchedSocketEntry {
    socket: Arc<tokio::net::UdpSocket>,
    inserted_at: Instant,
}

#[derive(Debug)]
struct ProbeEchoEntry {
    expires_at: Instant,
    first_hit: Option<oneshot::Sender<SocketAddr>>,
}

/// Shared state for per-remote punched UDP sockets and short-lived authenticated
/// UDP holepunch probe echoes.
///
/// Both maps are guarded by lock-free atomic counters so normal traffic incurs
/// zero lock overhead when no punched sockets or active probe echoes exist.
#[derive(Debug)]
pub(crate) struct PunchedUdpState {
    sockets: RwLock<HashMap<SocketAddr, PunchedSocketEntry>>,
    socket_count: AtomicUsize,
    recv_waker: AtomicWaker,
    probe_echoes: RwLock<HashMap<[u8; 16], ProbeEchoEntry>>,
    probe_count: AtomicUsize,
    metrics: Arc<SocketMetrics>,
}

impl PunchedUdpState {
    pub(crate) fn new(metrics: Arc<SocketMetrics>) -> Self {
        Self {
            sockets: RwLock::new(HashMap::new()),
            socket_count: AtomicUsize::new(0),
            recv_waker: AtomicWaker::new(),
            probe_echoes: RwLock::new(HashMap::new()),
            probe_count: AtomicUsize::new(0),
            metrics,
        }
    }

    #[inline]
    fn canonical(addr: SocketAddr) -> SocketAddr {
        SocketAddr::new(addr.ip().to_canonical(), addr.port())
    }

    #[inline]
    fn has_probe_echoes(&self) -> bool {
        self.probe_count.load(Ordering::Acquire) > 0
    }

    pub(crate) fn attach_socket(
        &self,
        remote: SocketAddr,
        socket: std::net::UdpSocket,
    ) -> io::Result<()> {
        let remote = Self::canonical(remote);
        socket.set_nonblocking(true)?;
        let async_sock = Arc::new(tokio::net::UdpSocket::from_std(socket)?);

        {
            let mut map = self.sockets.write().expect("punched sockets lock poisoned");
            if !map.contains_key(&remote)
                && map.len() >= MAX_PUNCHED_SOCKETS
                && let Some(oldest_key) = map
                    .iter()
                    .min_by_key(|(_, entry)| entry.inserted_at)
                    .map(|(key, _)| *key)
            {
                map.remove(&oldest_key);
            }
            map.insert(
                remote,
                PunchedSocketEntry {
                    socket: async_sock,
                    inserted_at: Instant::now(),
                },
            );
            self.socket_count.store(map.len(), Ordering::SeqCst);
        }

        self.recv_waker.wake();
        debug!(%remote, "attached punched UDP socket");
        Ok(())
    }

    pub(crate) fn detach_socket(&self, remote: SocketAddr) {
        let remote = Self::canonical(remote);
        let mut map = self.sockets.write().expect("punched sockets lock poisoned");
        if map.remove(&remote).is_some() {
            self.socket_count.store(map.len(), Ordering::SeqCst);
            debug!(%remote, "detached punched UDP socket");
        }
    }

    pub(crate) fn clear_sockets(&self) {
        let mut map = self.sockets.write().expect("punched sockets lock poisoned");
        if !map.is_empty() {
            map.clear();
            self.socket_count.store(0, Ordering::SeqCst);
            debug!("cleared all punched UDP sockets");
        }
    }

    pub(crate) fn register_probe_echo(
        &self,
        nonce: [u8; 16],
        ttl: Duration,
    ) -> oneshot::Receiver<SocketAddr> {
        let (tx, rx) = oneshot::channel();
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
                first_hit: Some(tx),
            },
        );
        self.probe_count.store(map.len(), Ordering::Release);
        rx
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
        let now = Instant::now();

        let mut map = self
            .probe_echoes
            .write()
            .expect("probe echoes lock poisoned");
        let entry = map.get_mut(&nonce)?;
        if entry.expires_at <= now {
            map.remove(&nonce);
            self.probe_count.store(map.len(), Ordering::Release);
            return None;
        }
        if let Some(tx) = entry.first_hit.take() {
            let _ = tx.send(src);
        }

        let mut ack = [0u8; UDP_PROBE_LEN];
        ack[..4].copy_from_slice(&UDP_PROBE_MAGIC_ACK);
        ack[4..22].copy_from_slice(&data[4..22]);
        Some(ack)
    }

    fn socket_for(&self, dst: SocketAddr) -> Option<Arc<tokio::net::UdpSocket>> {
        if self.socket_count.load(Ordering::Acquire) == 0 {
            return None;
        }
        let dst = Self::canonical(dst);
        let map = self.sockets.read().expect("punched sockets lock poisoned");
        map.get(&dst).map(|entry| entry.socket.clone())
    }

    fn poll_send_punched(
        &self,
        cx: &mut Context<'_>,
        dst: SocketAddr,
        transmit: &Transmit<'_>,
    ) -> Option<Poll<io::Result<()>>> {
        let sock = self.socket_for(dst)?;
        let canonical_dst = Self::canonical(dst);
        let seg = transmit
            .segment_size
            .unwrap_or(transmit.contents.len())
            .max(1);
        let mut chunks = transmit.contents.chunks(seg);
        let Some(first) = chunks.next() else {
            return Some(Poll::Ready(Ok(())));
        };

        let mut bytes_sent = match sock.poll_send_to(cx, first, canonical_dst) {
            Poll::Pending => return Some(Poll::Pending),
            Poll::Ready(Err(err)) => return Some(Poll::Ready(Err(err))),
            Poll::Ready(Ok(n)) => n as u64,
        };

        for chunk in chunks {
            match sock.try_send_to(chunk, canonical_dst) {
                Ok(n) => bytes_sent += n as u64,
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => break,
                Err(err) => {
                    debug!(%canonical_dst, "punched UDP segmented send error: {err:#}");
                    break;
                }
            }
        }

        match canonical_dst {
            SocketAddr::V4(_) => {
                self.metrics.send_ipv4.inc_by(bytes_sent);
            }
            SocketAddr::V6(_) => {
                self.metrics.send_ipv6.inc_by(bytes_sent);
            }
        }
        Some(Poll::Ready(Ok(())))
    }

    fn poll_recv_punched(
        &self,
        cx: &mut Context<'_>,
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
        if bufs.is_empty() {
            return Poll::Pending;
        }

        // Register waker BEFORE inspecting `socket_count` so a concurrent
        // `attach_socket` cannot miss waking this task.
        self.recv_waker.register(cx.waker());
        if self.socket_count.load(Ordering::SeqCst) == 0 {
            return Poll::Pending;
        }

        let snapshot: Vec<Arc<tokio::net::UdpSocket>> = {
            let map = self.sockets.read().expect("punched sockets lock poisoned");
            map.values().map(|entry| entry.socket.clone()).collect()
        };

        for sock in snapshot {
            let first_recv = loop {
                let mut read_buf = tokio::io::ReadBuf::new(&mut bufs[0]);
                match sock.poll_recv_from(cx, &mut read_buf) {
                    Poll::Pending => break None,
                    Poll::Ready(Err(err)) if err.kind() == io::ErrorKind::ConnectionReset => {
                        trace!("ignoring ICMP ConnectionReset on punched UDP socket");
                        continue;
                    }
                    Poll::Ready(Err(err)) => {
                        debug!("punched UDP socket recv error: {err:#}");
                        break None;
                    }
                    Poll::Ready(Ok(src)) => break Some((src, read_buf.filled().len())),
                }
            };

            let Some((first_src, first_len)) = first_recv else {
                continue;
            };

            Self::fill_recv_slot(&mut metas[0], &mut recv_infos[0], first_src, first_len);
            let mut count = 1;

            while count < bufs.len() {
                match sock.try_recv_from(&mut bufs[count]) {
                    Ok((len, src)) => {
                        Self::fill_recv_slot(&mut metas[count], &mut recv_infos[count], src, len);
                        count += 1;
                    }
                    Err(err) if err.kind() == io::ErrorKind::ConnectionReset => continue,
                    Err(err) if err.kind() == io::ErrorKind::WouldBlock => break,
                    Err(err) => {
                        debug!("punched UDP socket batch recv error: {err:#}");
                        break;
                    }
                }
            }
            return Poll::Ready(Ok(count));
        }

        Poll::Pending
    }

    fn fill_recv_slot(
        meta: &mut noq_udp::RecvMeta,
        recv_info: &mut RecvInfo,
        src: SocketAddr,
        len: usize,
    ) {
        let canonical = Self::canonical(src);
        let noq_addr = match canonical.ip() {
            IpAddr::V4(ipv4) => SocketAddr::new(ipv4.to_ipv6_mapped().into(), canonical.port()),
            IpAddr::V6(ipv6) => SocketAddr::new(ipv6.into(), canonical.port()),
        };
        let mut recv_meta = noq_udp::RecvMeta::default();
        recv_meta.addr = noq_addr;
        recv_meta.len = len;
        recv_meta.stride = len;
        *meta = recv_meta;
        *recv_info = RecvInfo::from_addr(canonical.into());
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
                        let first_len = if meta.stride > 0 && meta.stride < meta.len {
                            meta.stride
                        } else {
                            meta.len
                        };
                        if let Some(ack) = self
                            .punched
                            .try_handle_probe_packet(canonical, &bufs[i][..first_len])
                        {
                            let _ = self.socket.try_send_noq(&noq_udp::Transmit {
                                destination: canonical,
                                ecn: None,
                                contents: &ack,
                                segment_size: None,
                                src_ip: None,
                            });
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
            punched: self.punched.clone(),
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
    punched: Arc<PunchedUdpState>,
}

impl IpNetworkChangeSender {
    pub(super) fn rebind(&self) -> io::Result<()> {
        self.punched.clear_sockets();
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
        self.default_v4_index
            .and_then(|i| self.v4.get(i))
            .or_else(|| self.v4.first())
            .map(|t| t.socket.clone())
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

        let mut req = [0u8; UDP_PROBE_LEN];
        req[..4].copy_from_slice(&UDP_PROBE_MAGIC_REQ);
        req[4..20].copy_from_slice(&nonce);
        req[20..22].copy_from_slice(&0x1234u16.to_be_bytes());

        // Unregistered nonce is ignored.
        assert!(state.try_handle_probe_packet(src, &req).is_none());

        let rx = state.register_probe_echo(nonce, Duration::from_secs(5));
        // Wrong magic (e.g. QUIC fixed bit set) is ignored.
        let mut quic_like = req;
        quic_like[0] = 0x40;
        assert!(state.try_handle_probe_packet(src, &quic_like).is_none());

        // Matching probe produces ACK with identical nonce + tag and notifies first_hit.
        let ack = state
            .try_handle_probe_packet(src, &req)
            .expect("expected probe ack");
        assert_eq!(&ack[..4], &UDP_PROBE_MAGIC_ACK);
        assert_eq!(&ack[4..22], &req[4..22]);
        assert_eq!(rx.await.unwrap(), src);

        // Second matching probe still gets echoed while TTL is active.
        assert!(state.try_handle_probe_packet(src, &req).is_some());

        // Explicit unregister disables echo immediately.
        state.unregister_probe_echo(&nonce);
        assert!(state.try_handle_probe_packet(src, &req).is_none());
    }

    #[tokio::test]
    async fn test_punched_socket_gso_split_and_recv_wakeup() -> n0_error::Result {
        let metrics = EndpointMetrics::default();
        let state = Arc::new(PunchedUdpState::new(metrics.socket.clone()));

        let peer = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
        let peer_addr = peer.local_addr()?;

        // Start a recv task BEFORE attaching the socket to verify AtomicWaker wakeup.
        let state_recv = state.clone();
        let recv_task = tokio::spawn(async move {
            let mut raw_buf = vec![0u8; 64];
            let mut metas = [noq_udp::RecvMeta::default()];
            let mut recv_infos = [RecvInfo::default()];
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
        state.attach_socket(peer_addr, local_std)?;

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

        // Reply from peer -> recv_task should wake up and deliver canonical Addr::Ip(peer_addr).
        peer.send_to(b"hello-punched", local_addr).await?;
        let (data, remote) = tokio::time::timeout(Duration::from_secs(2), recv_task)
            .await
            .expect("recv_task timed out")
            .expect("recv_task panicked");
        assert_eq!(data, b"hello-punched");
        assert_eq!(remote, super::super::Addr::Ip(peer_addr));

        // Detaching stops routing through punched_sockets.
        state.detach_socket(peer_addr);
        assert!(state.socket_for(peer_addr).is_none());
        Ok(())
    }
}
