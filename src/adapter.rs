//! Core TCP state machine.
//!
//! [`Adapter`] owns the underlying transport and manages all TCP connections.
//! It is the entry point for both usage patterns exposed by this crate:
//!
//! - **Single-task use**:  keep the `Adapter` directly and open streams with
//!   [`crate::stream::AdapterStream::connect`].
//! - **Multi-task use**: call [`Adapter::to_async_handle`] to move the adapter
//!   into a background task and obtain an [`crate::handle::AdapterHandle`] that
//!   can be shared across threads.
//!
//! See the [crate-level documentation](crate) for a full comparison.

use std::{
    collections::{HashMap, VecDeque},
    io::ErrorKind,
    net::IpAddr,
    sync::Arc,
};

#[cfg(feature = "pcap")]
use std::path::Path;

use crate::time::Instant;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tracing::{debug, trace, warn};

use crate::packets::{Ipv4Packet, Ipv6Packet, ProtocolNumber, TcpFlags, TcpPacket, UdpPacket};
use crate::{PcapLog, ReadWrite, packets::IpParseError};

/// A received UDP datagram, addressed from `peer_ip:source_port` to the local
/// `destination_port`. UDP is connectionless, so there is no socket state
/// beyond the set of bound local ports.
#[derive(Debug, Clone)]
pub struct UdpDatagram {
    pub source_port: u16,
    pub destination_port: u16,
    pub data: Vec<u8>,
}

/// Maximum number of retransmission attempts before a connection is killed.
const MAX_RETRIES: u32 = 5;

/// Initial retransmission timeout in milliseconds. Doubles on each retry.
const INITIAL_RTO_MS: u64 = 200;

const OUR_WSCALE: u8 = 8;

/// Lowest local port the stack will pick for an outbound connection. Ports
/// below this are reserved for well-known services; handing one out risks
/// colliding with a listener on the peer's side of the tunnel.
const MIN_EPHEMERAL_PORT: u16 = 1024;

/// How long a connect attempt may stay in `WaitingForSyn` before it is failed
/// with `TimedOut`. Overridden via [`Adapter::set_connect_timeout`].
///
/// This is the *single* authority on connect timeouts: callers must not layer
/// a shorter deadline of their own on top, or a handshake that completes just
/// past the caller's deadline leaves an established connection nobody owns.
const DEFAULT_CONNECT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// Default cap on bytes in flight per connection, in bytes. Overridden via
/// [`Adapter::set_send_window`].
const DEFAULT_SEND_WINDOW: usize = 1 << 20; // 1 MiB

// ---------------------------------------------------------------------------
// Unacknowledged segment tracking
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct UnackedSegment {
    seq: u32,
    data: Arc<[u8]>,
    sent_at: Instant,
    retries: u32,
}

impl UnackedSegment {
    fn rto(&self) -> std::time::Duration {
        // 200ms, 400ms, 800ms, 1600ms, 3200ms, 6400ms (capped)
        std::time::Duration::from_millis(INITIAL_RTO_MS << self.retries.min(6))
    }

    fn is_timed_out(&self) -> bool {
        self.sent_at.elapsed() >= self.rto()
    }
}

// ---------------------------------------------------------------------------
// In-progress connects
// ---------------------------------------------------------------------------

/// Bookkeeping for a connection still waiting on its SYN-ACK.
///
/// Connects are tracked here rather than driven by a blocking `connect()`
/// loop so that a handshake to an unreachable port cannot stall the adapter's
/// event loop — and with it every other stream on the tunnel.
#[derive(Debug, Clone)]
struct PendingConnect {
    /// When the connect was first attempted, for the overall timeout.
    started: Instant,
    /// When the most recent SYN went out, for retransmission.
    syn_sent_at: Instant,
    /// Number of SYN retransmissions so far, for exponential back-off.
    retries: u32,
}

impl PendingConnect {
    fn new() -> Self {
        let now = Instant::now();
        Self {
            started: now,
            syn_sent_at: now,
            retries: 0,
        }
    }

    /// Back-off before the next SYN retransmission: 200ms, 400ms, 800ms, …
    fn syn_rto(&self) -> std::time::Duration {
        std::time::Duration::from_millis(INITIAL_RTO_MS << self.retries.min(6))
    }

    /// When this connect next needs attention: either a SYN retransmission or
    /// the overall timeout, whichever comes first.
    fn deadline(&self, connect_timeout: std::time::Duration) -> Instant {
        let retry_at = self.syn_sent_at + self.syn_rto();
        let give_up_at = self.started + connect_timeout;
        retry_at.min(give_up_at)
    }
}

/// Outcome of a connect attempt, reported by [`Adapter::poll_connects`].
#[derive(Debug)]
pub(crate) struct ConnectOutcome {
    pub(crate) host_port: u16,
    pub(crate) result: Result<(), std::io::Error>,
}

// ---------------------------------------------------------------------------
// Connection state
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct ConnectionState {
    /// Next sequence number we will send.
    seq: u32,
    /// Next sequence number we expect from the peer (= what we put in ACK field).
    ack: u32,
    host_port: u16,
    peer_port: u16,
    read_buffer: Vec<u8>,
    write_buffer: VecDeque<u8>,
    status: ConnectionStatus,
    /// Segments we have sent but not yet received an ACK for, in send order.
    unacked: VecDeque<UnackedSegment>,
    bytes_in_flight: usize,
    peer_window: u32,
    peer_wscale: Option<u8>,
    /// The peer sent a FIN that lined up with `ack`, so no more data will
    /// arrive. This is a *clean* half-close, not an error: whatever is already
    /// in `read_buffer` is still valid and must be delivered before the reader
    /// is told about EOF.
    peer_fin: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum ConnectionStatus {
    WaitingForSyn,
    Connected,
    Error(ErrorKind),
}

impl ConnectionState {
    fn new(host_port: u16, peer_port: u16) -> Self {
        Self {
            seq: rand::random(),
            ack: 0,
            host_port,
            peer_port,
            read_buffer: Vec::new(),
            write_buffer: VecDeque::new(),
            status: ConnectionStatus::WaitingForSyn,
            unacked: VecDeque::new(),
            bytes_in_flight: 0,
            peer_window: 0,
            peer_wscale: None,
            peer_fin: false,
        }
    }

    /// True once the peer has half-closed *and* everything they sent has been
    /// handed to the reader. Only then may the reader be shown EOF.
    fn read_exhausted(&self) -> bool {
        self.peer_fin && self.read_buffer.is_empty()
    }
}

// ---------------------------------------------------------------------------
// Sequence number helpers (wrapping arithmetic)
// ---------------------------------------------------------------------------

/// Returns true if `a < b` in TCP sequence-number space.
#[inline]
fn seq_lt(a: u32, b: u32) -> bool {
    (b.wrapping_sub(a) as i32) > 0
}

/// Returns true if `a <= b` in TCP sequence-number space.
#[inline]
fn seq_lte(a: u32, b: u32) -> bool {
    (b.wrapping_sub(a) as i32) >= 0
}

// ---------------------------------------------------------------------------
// Adapter
// ---------------------------------------------------------------------------

/// A userspace TCP stack backed by an arbitrary [`crate::ReadWrite`] transport.
///
/// `Adapter` drives the TCP state machine: it sends and receives raw IPv4/IPv6
/// packets over `peer`, maintains per-connection state, and implements
/// stop-and-wait retransmission.
///
/// # Lifecycle
///
/// 1. Construct with [`Adapter::new`], supplying the framed transport and the
///    local/remote IP addresses.
/// 2. Open connections with [`crate::stream::AdapterStream::connect`] **or** call
///    [`Adapter::to_async_handle`] to get a thread-safe [`crate::handle::AdapterHandle`].
/// 3. Optionally enable PCAP logging with [`Adapter::pcap`].
///
/// See the [crate-level documentation](crate) for a full comparison of both
/// usage patterns.
/// Default MSS: IPv6 min MTU (1280) minus headers.
const DEFAULT_MSS: usize = 1280 - 40 - 20;

/// Largest IP packet that can appear on the transport: a 40-byte IPv6 header
/// plus the maximum `payload_length` the 16-bit field can express. IPv4's
/// `total_length` is also 16-bit, so this bounds both families.
///
/// The receive buffer is sized to this from the start. A fixed 65536-byte
/// buffer could not hold a maximum-size IPv6 packet at all: the parser would
/// keep returning `NotEnough`, the next `read` would be handed an empty slice,
/// and its `Ok(0)` would be misread as the transport closing — killing the
/// whole tunnel over one large datagram.
const MAX_IP_PACKET: usize = 40 + u16::MAX as usize;

#[derive(Debug)]
pub struct Adapter {
    peer: Box<dyn ReadWrite>,
    host_ip: IpAddr,
    peer_ip: IpAddr,
    states: HashMap<u16, ConnectionState>,
    /// Connections still waiting on a SYN-ACK, keyed by local port.
    pending_connects: HashMap<u16, PendingConnect>,
    /// How long a connect may wait for its SYN-ACK.
    connect_timeout: std::time::Duration,
    dropped: Vec<u16>,
    /// Receive staging buffer, parsed as the window `read_buf[head..tail]`.
    ///
    /// Consuming a packet only advances `head`, so the common path costs no
    /// copying; the bytes are moved down only when `tail` actually reaches the
    /// end of the buffer. The previous code memmoved the entire remainder on
    /// every packet, which made a full buffer O(N²) in packets drained.
    read_buf: Vec<u8>,
    /// Start of not-yet-parsed data in `read_buf`.
    head: usize,
    /// End of valid data in `read_buf`.
    tail: usize,
    pcap: Option<PcapLog>,
    /// Maximum Segment Size for TCP data (payload only, no headers).
    mss: usize,
    send_window: usize,
    udp_sockets: HashMap<u16, VecDeque<UdpDatagram>>,
    /// IP packets waiting to be written to `peer`, oldest first. Writes go
    /// through here because the adapter's futures are raced in `select!`s and
    /// may be dropped at any await: a cancelled `write_all` would leave a
    /// partial IP packet on the transport and desync the peer's framing.
    outbox: VecDeque<Vec<u8>>,
    /// How much of `outbox.front()` has already been written.
    outbox_offset: usize,
}

impl Adapter {
    pub fn new(peer: Box<dyn ReadWrite>, host_ip: IpAddr, peer_ip: IpAddr) -> Self {
        Self {
            peer,
            host_ip,
            peer_ip,
            states: HashMap::new(),
            pending_connects: HashMap::new(),
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            dropped: Vec::new(),
            read_buf: vec![0u8; MAX_IP_PACKET],
            head: 0,
            tail: 0,
            pcap: None,
            mss: DEFAULT_MSS,
            send_window: DEFAULT_SEND_WINDOW,
            udp_sockets: HashMap::new(),
            outbox: VecDeque::new(),
            outbox_offset: 0,
        }
    }

    /// Set the Maximum Segment Size (MSS) for outbound TCP segments.
    ///
    /// This should be `MTU - 40 (IPv6 header) - 20 (TCP header)` for the
    /// tunnel you are using. Defaults to 1220 (based on IPv6 min MTU 1280).
    pub fn set_mss(&mut self, mss: usize) -> &mut Self {
        self.mss = mss;
        self
    }

    pub fn set_send_window(&mut self, window: usize) -> &mut Self {
        self.send_window = window;
        self
    }

    /// How long a connect attempt may wait for its SYN-ACK before failing with
    /// `TimedOut`. Defaults to 10s.
    ///
    /// This is the only connect deadline in the stack. Wrapping a connect in a
    /// shorter external timeout reintroduces the bug this replaced: the caller
    /// walks away while the handshake is still in flight, and a SYN-ACK that
    /// lands afterwards establishes a connection with no owner.
    pub fn set_connect_timeout(&mut self, timeout: std::time::Duration) -> &mut Self {
        self.connect_timeout = timeout;
        self
    }

    /// The local (host) IP address of this tunnel endpoint.
    pub fn host_ip(&self) -> IpAddr {
        self.host_ip
    }

    /// The remote (peer/device) IP address of this tunnel endpoint.
    pub fn peer_ip(&self) -> IpAddr {
        self.peer_ip
    }

    /// Wraps this adapter in a thread-safe handle.
    pub fn to_async_handle(self) -> crate::handle::AdapterHandle {
        crate::handle::AdapterHandle::new(self)
    }

    // -----------------------------------------------------------------------
    // Public API
    // -----------------------------------------------------------------------

    /// Pick a free local port for a new outbound connection.
    ///
    /// Ports below [`MIN_EPHEMERAL_PORT`] are skipped, and ports belonging to
    /// a live connection or an in-flight connect are avoided.
    fn pick_host_port(&self) -> Result<u16, std::io::Error> {
        // Bounded so a (pathologically) full table can't spin forever.
        for _ in 0..4096 {
            let p: u16 = rand::random();
            if p >= MIN_EPHEMERAL_PORT
                && !self.states.contains_key(&p)
                && !self.pending_connects.contains_key(&p)
            {
                return Ok(p);
            }
        }
        Err(std::io::Error::new(
            ErrorKind::AddrInUse,
            "no free local port",
        ))
    }

    /// Start a connection and return its local port immediately, without
    /// waiting for the handshake.
    ///
    /// The SYN is queued on the outbox; the caller is expected to drive the
    /// adapter (via [`Adapter::process_tcp_packet`] /
    /// [`Adapter::write_buffer_flush`]) and collect the result from
    /// [`Adapter::poll_connects`]. Nothing here awaits the peer, so a connect
    /// to a port that never answers costs other streams nothing.
    pub(crate) fn begin_connect(&mut self, port: u16) -> Result<u16, std::io::Error> {
        let host_port = self.pick_host_port()?;
        self.states
            .insert(host_port, ConnectionState::new(host_port, port));

        // Queue the SYN. If it cannot even be built, drop the state back out
        // rather than leaving an orphan behind: the old code returned early
        // through `?` here and leaked the entry for the lifetime of the stack.
        if let Err(e) = self.queue_syn(host_port) {
            self.states.remove(&host_port);
            return Err(e);
        }
        self.pending_connects
            .insert(host_port, PendingConnect::new());
        Ok(host_port)
    }

    /// Advance in-flight connects: retransmit SYNs whose back-off has elapsed,
    /// fail the ones past [`Adapter::set_connect_timeout`], and report any that
    /// have settled.
    ///
    /// Returns one entry per connect that finished (successfully or not); those
    /// are removed from the pending set. Must be called from the adapter's
    /// driver loop, both after processing packets and when
    /// [`Adapter::next_connect_deadline`] expires.
    pub(crate) async fn poll_connects(&mut self) -> Vec<ConnectOutcome> {
        if self.pending_connects.is_empty() {
            return Vec::new();
        }

        let mut outcomes = Vec::new();
        let mut retransmit = Vec::new();

        let ports: Vec<u16> = self.pending_connects.keys().copied().collect();
        for hp in ports {
            // A connect whose state vanished (closed underneath us) is simply
            // forgotten; there is nobody left to report to.
            let Some(status) = self.states.get(&hp).map(|s| s.status.clone()) else {
                self.pending_connects.remove(&hp);
                continue;
            };

            match status {
                ConnectionStatus::Connected => {
                    self.pending_connects.remove(&hp);
                    outcomes.push(ConnectOutcome {
                        host_port: hp,
                        result: Ok(()),
                    });
                }
                ConnectionStatus::Error(kind) => {
                    self.pending_connects.remove(&hp);
                    self.states.remove(&hp);
                    outcomes.push(ConnectOutcome {
                        host_port: hp,
                        result: Err(std::io::Error::new(kind, "failed to connect")),
                    });
                }
                ConnectionStatus::WaitingForSyn => {
                    let Some(pending) = self.pending_connects.get_mut(&hp) else {
                        continue;
                    };
                    if pending.started.elapsed() >= self.connect_timeout {
                        debug!("connect on hp={hp} timed out waiting for SYN-ACK");
                        self.pending_connects.remove(&hp);
                        self.states.remove(&hp);
                        outcomes.push(ConnectOutcome {
                            host_port: hp,
                            result: Err(std::io::Error::new(ErrorKind::TimedOut, "SYN timed out")),
                        });
                    } else if pending.syn_sent_at.elapsed() >= pending.syn_rto() {
                        pending.retries += 1;
                        pending.syn_sent_at = Instant::now();
                        retransmit.push(hp);
                    }
                }
            }
        }

        for hp in retransmit {
            debug!("retransmitting SYN for hp={hp}");
            if let Err(e) = self.queue_syn(hp) {
                self.pending_connects.remove(&hp);
                self.states.remove(&hp);
                outcomes.push(ConnectOutcome {
                    host_port: hp,
                    result: Err(e),
                });
            }
        }

        outcomes
    }

    /// The soonest an in-flight connect needs attention, for the driver's
    /// `select!` timer. `None` when nothing is connecting.
    pub(crate) fn next_connect_deadline(&self) -> Option<Instant> {
        self.pending_connects
            .values()
            .map(|p| p.deadline(self.connect_timeout))
            .min()
    }

    /// Blocking connect, for the single-task [`crate::stream::AdapterStream`]
    /// path where the caller owns the adapter outright and has no other
    /// streams to starve.
    ///
    /// Built on [`Adapter::begin_connect`] / [`Adapter::poll_connects`] so both
    /// entry points share one handshake implementation and one timeout.
    pub(crate) async fn connect(&mut self, port: u16) -> Result<u16, std::io::Error> {
        let host_port = self.begin_connect(port)?;
        loop {
            // Report the SYN (and any retransmission) before waiting on the peer.
            for outcome in self.poll_connects().await {
                if outcome.host_port == host_port {
                    return outcome.result.map(|()| host_port);
                }
            }

            let deadline = self.next_connect_deadline();
            let wait = deadline
                .map(|d| d.saturating_duration_since(Instant::now()))
                .unwrap_or(std::time::Duration::from_millis(INITIAL_RTO_MS));

            tokio::select! {
                r = self.process_tcp_packet() => r?,
                _ = crate::time::sleep(wait) => {}
            }
        }
    }

    #[cfg(feature = "pcap")]
    pub async fn pcap(&mut self, path: impl AsRef<Path>) -> Result<(), std::io::Error> {
        let mut file = tokio::fs::File::create(path).await?;
        file.write_all(&0xa1b2c3d4_u32.to_le_bytes()).await?;
        file.write_all(&2_u16.to_le_bytes()).await?;
        file.write_all(&4_u16.to_le_bytes()).await?;
        file.write_all(&0_i32.to_le_bytes()).await?;
        file.write_all(&0_u32.to_le_bytes()).await?;
        file.write_all(&(u16::MAX as u32).to_le_bytes()).await?;
        file.write_all(&101_u32.to_le_bytes()).await?;
        self.pcap = Some(std::sync::Arc::new(tokio::sync::Mutex::new(file)));
        Ok(())
    }

    pub(crate) async fn close(&mut self, host_port: u16) -> Result<(), std::io::Error> {
        // A connect that is still handshaking has no owner once it is closed.
        self.pending_connects.remove(&host_port);
        if let Some(state) = self.states.remove(&host_port) {
            let tcp = TcpPacket::create(
                self.host_ip,
                self.peer_ip,
                state.host_port,
                state.peer_port,
                state.seq,
                state.ack,
                TcpFlags {
                    fin: true,
                    ack: true,
                    ..Default::default()
                },
                u16::MAX - 1,
                &[],
                &[],
            );
            let ip = self.ip_wrap(&tcp);
            self.log_packet(&ip)?;
            self.send_packet(ip).await?;
            Ok(())
        } else {
            Err(std::io::Error::new(
                ErrorKind::NotConnected,
                "not connected",
            ))
        }
    }

    pub(crate) fn connection_drop(&mut self, host_port: u16) {
        self.dropped.push(host_port);
    }

    pub(crate) fn queue_send(
        &mut self,
        payload: &[u8],
        host_port: u16,
    ) -> Result<(), std::io::Error> {
        match self.states.get_mut(&host_port) {
            Some(s) => {
                s.write_buffer.extend(payload.iter().copied());
                Ok(())
            }
            None => Err(std::io::Error::new(
                ErrorKind::NotConnected,
                "not connected",
            )),
        }
    }

    pub(crate) fn uncache(
        &mut self,
        to_copy: usize,
        host_port: u16,
    ) -> Result<Vec<u8>, std::io::Error> {
        match self.states.get_mut(&host_port) {
            Some(s) => {
                let n = to_copy.min(s.read_buffer.len());
                let out = s.read_buffer[..n].to_vec();
                s.read_buffer.drain(..n);
                Ok(out)
            }
            None => Err(std::io::Error::new(
                ErrorKind::NotConnected,
                "not connected",
            )),
        }
    }

    pub(crate) fn uncache_all(&mut self, host_port: u16) -> Result<Vec<u8>, std::io::Error> {
        match self.states.get_mut(&host_port) {
            Some(s) => {
                let out = std::mem::take(&mut s.read_buffer);
                Ok(out)
            }
            None => Err(std::io::Error::new(
                ErrorKind::NotConnected,
                "not connected",
            )),
        }
    }

    pub(crate) fn cache_read(
        &mut self,
        payload: &[u8],
        host_port: u16,
    ) -> Result<(), std::io::Error> {
        match self.states.get_mut(&host_port) {
            Some(s) => {
                s.read_buffer.extend_from_slice(payload);
                Ok(())
            }
            None => Err(std::io::Error::new(
                ErrorKind::NotConnected,
                "not connected",
            )),
        }
    }

    pub(crate) fn get_status(&self, host_port: u16) -> Result<ConnectionStatus, std::io::Error> {
        match self.states.get(&host_port) {
            Some(s) => Ok(s.status.clone()),
            None => Err(std::io::Error::new(
                ErrorKind::NotConnected,
                "not connected",
            )),
        }
    }

    /// True once the peer has half-closed and every byte they sent has been
    /// drained. The reader may be shown EOF at this point, and not before.
    pub(crate) fn read_exhausted(&self, host_port: u16) -> bool {
        self.states
            .get(&host_port)
            .is_some_and(ConnectionState::read_exhausted)
    }

    /// Read whatever has arrived, waiting if nothing has yet.
    ///
    /// An empty `Ok` means clean end-of-stream: the peer sent a FIN and the
    /// buffer is drained. Errors are reserved for actual failures.
    pub(crate) async fn recv(&mut self, host_port: u16) -> Result<Vec<u8>, std::io::Error> {
        loop {
            if let Some(state) = self.states.get_mut(&host_port) {
                if !state.read_buffer.is_empty() {
                    return Ok(std::mem::take(&mut state.read_buffer));
                }
                if let ConnectionStatus::Error(e) = state.status {
                    return Err(std::io::Error::new(e, "socket io error"));
                }
                if state.peer_fin {
                    // Clean EOF, not an error. Waiting for more would hang.
                    return Ok(Vec::new());
                }
            } else {
                return Err(std::io::Error::new(
                    ErrorKind::NotConnected,
                    "not connected",
                ));
            }
            self.process_tcp_packet().await?;
        }
    }

    /// Queue an IP packet and write out as much of the outbox as possible.
    async fn send_packet(&mut self, ip: Vec<u8>) -> Result<(), std::io::Error> {
        self.outbox.push_back(ip);
        self.flush_outbox().await
    }

    /// Write queued packets to the transport. Cancel safe: each `write` either
    /// completes and is recorded in `outbox_offset`, or writes nothing.
    async fn flush_outbox(&mut self) -> Result<(), std::io::Error> {
        if self.outbox.is_empty() {
            return Ok(());
        }
        while let Some(packet) = self.outbox.front() {
            let n = self.peer.write(&packet[self.outbox_offset..]).await?;
            if n == 0 {
                return Err(std::io::Error::new(
                    ErrorKind::WriteZero,
                    "transport accepted no bytes",
                ));
            }
            self.outbox_offset += n;
            if self.outbox_offset == packet.len() {
                self.outbox.pop_front();
                self.outbox_offset = 0;
            }
        }
        self.peer.flush().await
    }

    // -----------------------------------------------------------------------
    // Flush / retransmit
    // -----------------------------------------------------------------------

    /// Returns true if any connection has unacked segments in flight, pending write-buffer bytes,
    /// or connections waiting for SYN-ACK.
    #[inline]
    pub(crate) fn has_pending_work(&self) -> bool {
        !self.dropped.is_empty()
            || !self.outbox.is_empty()
            || !self.pending_connects.is_empty()
            || self.states.values().any(|s| {
                !s.unacked.is_empty()
                    || !s.write_buffer.is_empty()
                    || matches!(s.status, ConnectionStatus::WaitingForSyn)
            })
    }

    /// Drain pending write-buffer data into outbound segments, up to the
    /// effective send window (`min(send_window, peer_window)`), then check
    /// for timed-out retransmissions.
    pub(crate) async fn write_buffer_flush(&mut self) -> Result<(), std::io::Error> {
        // Finish writing anything a cancelled flush left behind first.
        self.flush_outbox().await?;
        // Check retransmissions first so a timed-out connection is marked before
        // we attempt to send new data on it.
        self.check_retransmissions().await?;

        let host_ports: Vec<u16> = self.states.keys().cloned().collect();
        for hp in host_ports {
            // Inner loop: keep peeling off MSS-sized chunks until either the
            // write buffer is empty or the window is full.
            loop {
                let chunk: Arc<[u8]> = {
                    let Some(state) = self.states.get(&hp) else {
                        break;
                    };
                    if state.write_buffer.is_empty() {
                        break;
                    }
                    let cap = self.send_window.min(state.peer_window as usize);
                    if state.bytes_in_flight >= cap {
                        break;
                    }
                    let remaining = cap - state.bytes_in_flight;
                    let n = state.write_buffer.len().min(self.mss).min(remaining);
                    if n == 0 {
                        break;
                    }
                    let v: Vec<u8> = state.write_buffer.iter().take(n).copied().collect();
                    Arc::from(v)
                };

                let chunk_len = chunk.len();
                if self.psh(chunk, hp).await.is_err() {
                    break;
                }
                if let Some(state) = self.states.get_mut(&hp) {
                    state.write_buffer.drain(..chunk_len);
                }
            }
        }

        // Reap connections that were dropped while we had the lock.
        let dropped: Vec<u16> = self.dropped.drain(..).collect();
        for hp in dropped {
            if self.states.contains_key(&hp) {
                self.close(hp).await.ok();
            }
        }

        Ok(())
    }

    /// Check every connection for timed-out unacked segments. Retransmit the
    /// oldest in-flight segment with exponential back-off; kill the connection
    /// after MAX_RETRIES. Head-only retransmit suffices because TCP's
    /// cumulative ACK semantics cause the peer to ACK everything they have
    /// once the missing piece arrives.
    async fn check_retransmissions(&mut self) -> Result<(), std::io::Error> {
        let host_ports: Vec<u16> = self.states.keys().cloned().collect();

        for hp in host_ports {
            // Decide what to do before borrowing mutably.
            enum Action {
                Kill,
                Retransmit { seq: u32, data: Arc<[u8]> },
                None,
            }

            let action = match self.states.get(&hp) {
                Some(state) => match state.unacked.front() {
                    Some(seg) if seg.is_timed_out() => {
                        if seg.retries >= MAX_RETRIES {
                            Action::Kill
                        } else {
                            Action::Retransmit {
                                seq: seg.seq,
                                data: seg.data.clone(),
                            }
                        }
                    }
                    _ => Action::None,
                },
                None => Action::None,
            };

            match action {
                Action::Kill => {
                    warn!("hp={hp} timed out after {MAX_RETRIES} retransmissions; closing");
                    if let Some(state) = self.states.get_mut(&hp) {
                        state.status = ConnectionStatus::Error(ErrorKind::TimedOut);
                        // Nothing will be sent on this connection again. Leaving the
                        // segments queued would kill it again on every check and keep
                        // reporting pending work forever.
                        state.unacked.clear();
                        state.bytes_in_flight = 0;
                        state.write_buffer.clear();
                    }
                }
                Action::Retransmit { seq, data } => {
                    debug!("retransmitting {} bytes for hp={hp}", data.len());

                    // Bump retry counter before the await so it's visible even if we're cancelled.
                    if let Some(state) = self.states.get_mut(&hp)
                        && let Some(seg) = state.unacked.front_mut()
                    {
                        seg.retries += 1;
                        seg.sent_at = Instant::now();
                    }

                    let ip = {
                        let Some(state) = self.states.get(&hp) else {
                            continue;
                        };
                        let tcp = TcpPacket::create(
                            self.host_ip,
                            self.peer_ip,
                            state.host_port,
                            state.peer_port,
                            seq,
                            state.ack,
                            TcpFlags {
                                psh: true,
                                ack: true,
                                ..Default::default()
                            },
                            u16::MAX - 1,
                            &[],
                            &data,
                        );
                        self.ip_wrap(&tcp)
                    };

                    self.log_packet(&ip)?;
                    self.send_packet(ip).await?;
                }
                Action::None => {}
            }
        }

        Ok(())
    }

    // -----------------------------------------------------------------------
    // Packet processing
    // -----------------------------------------------------------------------

    pub(crate) async fn process_tcp_packet(&mut self) -> Result<(), std::io::Error> {
        tokio::select! {
            ip_packet = self.read_ip_packet() => {
                let (protocol, payload) = ip_packet?;
                match protocol {
                    p if p == ProtocolNumber::Tcp as u8 => {
                        self.process_tcp_packet_from_payload(&payload).await
                    }
                    p if p == ProtocolNumber::Udp as u8 => {
                        self.process_udp_packet(&payload);
                        Ok(())
                    }
                    _ => Ok(()),
                }
            }
            // Short timeout so retransmissions fire in the AdapterStream case
            // (the AdapterHandle has a 1ms tick that calls write_buffer_flush directly).
            _ = crate::time::sleep(std::time::Duration::from_millis(500)) => {
                self.check_retransmissions().await
            }
        }
    }

    /// Parse an inbound UDP datagram and queue it if its destination port is
    /// bound
    fn process_udp_packet(&mut self, payload: &[u8]) {
        let udp = match UdpPacket::parse(payload) {
            Ok(u) => u,
            Err(_) => return,
        };
        if let Some(queue) = self.udp_sockets.get_mut(&udp.destination_port) {
            trace!(
                "udp {} bytes -> local port {}",
                udp.payload.len(),
                udp.destination_port
            );
            queue.push_back(UdpDatagram {
                source_port: udp.source_port,
                destination_port: udp.destination_port,
                data: udp.payload,
            });
        }
    }

    /// Bind a local UDP port so inbound datagrams to it are queued
    pub(crate) fn bind_udp(&mut self, port: u16) -> u16 {
        let port = if port == 0 {
            loop {
                let p: u16 = rand::random();
                if p >= 1024 && !self.udp_sockets.contains_key(&p) {
                    break p;
                }
            }
        } else {
            port
        };
        self.udp_sockets.entry(port).or_default();
        port
    }

    pub(crate) fn unbind_udp(&mut self, port: u16) {
        self.udp_sockets.remove(&port);
    }

    /// Send a UDP datagram from `source_port` to the peer's `destination_port`.
    pub(crate) async fn send_udp(
        &mut self,
        source_port: u16,
        destination_port: u16,
        data: &[u8],
    ) -> Result<(), std::io::Error> {
        let udp = UdpPacket::create(
            self.host_ip,
            self.peer_ip,
            source_port,
            destination_port,
            data,
        );
        let ip = self.ip_wrap_proto(&udp, ProtocolNumber::Udp);
        self.log_packet(&ip)?;
        self.send_packet(ip).await
    }

    /// Drain all queued inbound UDP datagrams across every bound port.
    pub(crate) fn udp_drain(&mut self) -> Vec<UdpDatagram> {
        let mut out = Vec::new();
        for queue in self.udp_sockets.values_mut() {
            out.extend(queue.drain(..));
        }
        out
    }

    pub(crate) async fn process_tcp_packet_from_payload(
        &mut self,
        payload: &[u8],
    ) -> Result<(), std::io::Error> {
        let res = TcpPacket::parse(payload)?;
        let mut ack_me = None;

        if let Some(state) = self.states.get_mut(&res.destination_port) {
            // ------------------------------------------------------------------
            // ACK processing: advance the unacked window.
            // The peer's acknowledgment_number is the next seq they expect from us,
            // so any segment with (seg.seq + seg.len) <= ack_num has been received.
            // ------------------------------------------------------------------
            if res.flags.ack {
                let ack_num = res.acknowledgment_number;
                while let Some(seg) = state.unacked.front() {
                    let seg_end = seg.seq.wrapping_add(seg.data.len() as u32);
                    if seq_lte(seg_end, ack_num) {
                        let popped = state.unacked.pop_front().unwrap();
                        state.bytes_in_flight =
                            state.bytes_in_flight.saturating_sub(popped.data.len());
                    } else {
                        break;
                    }
                }
            }

            // Update peer's advertised receive window
            if !(res.flags.syn) {
                let shift = state.peer_wscale.unwrap_or(0);
                state.peer_window = (res.window_size as u32) << shift;
            }

            // ------------------------------------------------------------------
            // RST: hard close.
            // ------------------------------------------------------------------
            if res.flags.rst {
                warn!("RST on hp={}", res.destination_port);
                state.status = ConnectionStatus::Error(ErrorKind::ConnectionReset);
                return Ok(());
            }

            match state.status {
                ConnectionStatus::WaitingForSyn => {
                    // We expect a SYN-ACK.
                    if res.flags.syn && res.flags.ack {
                        // SYN-ACK: peer's SYN consumes one seq number.
                        state.ack = res.sequence_number.wrapping_add(1);
                        // Our SYN consumed one sequence number on our side.
                        state.seq = state.seq.wrapping_add(1);
                        state.status = ConnectionStatus::Connected;
                        state.peer_wscale = crate::packets::parse_window_scale(&res.options);
                        let shift = state.peer_wscale.unwrap_or(0);
                        state.peer_window = (res.window_size as u32) << shift;
                        ack_me = Some(res.destination_port);
                    }
                    // Anything else while waiting for SYN-ACK is ignored.
                }

                ConnectionStatus::Connected => {
                    // ----------------------------------------------------------
                    // Keep-alive probe: seq == RCV.NXT - 1, no payload.
                    // Just re-ACK without changing state.
                    // ----------------------------------------------------------
                    let is_keepalive = res.payload.is_empty()
                        && !res.flags.fin
                        && res.sequence_number.wrapping_add(1) == state.ack;

                    let seg_end = res.sequence_number.wrapping_add(res.payload.len() as u32);

                    if is_keepalive {
                        debug!("keep-alive on hp={}", res.destination_port);
                        ack_me = Some(res.destination_port);
                    } else if !res.payload.is_empty() {
                        // ------------------------------------------------------
                        // Data segment: enforce in-order delivery.
                        // ------------------------------------------------------
                        if seq_lte(res.sequence_number, state.ack) && seq_lt(state.ack, seg_end) {
                            let skip = state.ack.wrapping_sub(res.sequence_number) as usize;
                            if skip > 0 {
                                debug!(
                                    "overlapping data seq={} expected={} hp={}",
                                    res.sequence_number, state.ack, res.destination_port
                                );
                            }
                            state.read_buffer.extend(&res.payload[skip..]);
                            state.ack = seg_end;
                        } else if seq_lt(res.sequence_number, state.ack) {
                            // Duplicate (already received): re-ACK, don't buffer.
                            debug!(
                                "duplicate data seq={} expected={} hp={}",
                                res.sequence_number, state.ack, res.destination_port
                            );
                        } else {
                            debug!(
                                "out-of-order seq={} expected={} hp={}",
                                res.sequence_number, state.ack, res.destination_port
                            );
                        }
                        ack_me = Some(res.destination_port);
                    }

                    if res.flags.fin {
                        if seg_end == state.ack {
                            // In-order FIN: the peer is done sending. Record the
                            // half-close and stay `Connected` — this is not an
                            // error, and anything already buffered in
                            // `read_buffer` still has to reach the reader. The
                            // old code flipped straight to
                            // `Error(UnexpectedEof)`, which surfaced a normal
                            // end-of-stream to callers as a broken pipe.
                            state.ack = state.ack.wrapping_add(1);
                            state.peer_fin = true;
                            debug!("peer FIN on hp={}", res.destination_port);
                        }
                        ack_me = Some(res.destination_port);
                    }
                }

                ConnectionStatus::Error(_) => {
                    // Connection is already dead; ignore everything.
                    trace!(
                        "packet received on errored connection hp={}",
                        res.destination_port
                    );
                }
            }
        }

        if let Some(hp) = ack_me {
            self.ack(hp).await?;
        }
        Ok(())
    }

    // -----------------------------------------------------------------------
    // Low-level send helpers
    // -----------------------------------------------------------------------

    /// Build a SYN for `host_port` and put it on the outbox.
    ///
    /// Synchronous on purpose: queueing must not await, so that starting a
    /// connect cannot block the driver loop. The outbox is drained by the
    /// driver's normal `flush_outbox` pass.
    fn queue_syn(&mut self, host_port: u16) -> Result<(), std::io::Error> {
        let Some(state) = self.states.get(&host_port) else {
            return Err(std::io::Error::new(
                ErrorKind::NotConnected,
                "not connected",
            ));
        };
        // Advertise window scaling so the peer can scale its window field.
        let wscale = crate::packets::window_scale_option(OUR_WSCALE);
        let tcp = TcpPacket::create(
            self.host_ip,
            self.peer_ip,
            state.host_port,
            state.peer_port,
            state.seq,
            0,
            TcpFlags {
                syn: true,
                ..Default::default()
            },
            u16::MAX - 1,
            &wscale,
            &[],
        );
        let ip = self.ip_wrap(&tcp);
        self.log_packet(&ip)?;
        self.outbox.push_back(ip);
        Ok(())
    }

    async fn ack(&mut self, host_port: u16) -> Result<(), std::io::Error> {
        let Some(state) = self.states.get(&host_port) else {
            return Err(std::io::Error::new(
                ErrorKind::NotConnected,
                "not connected",
            ));
        };
        let tcp = TcpPacket::create(
            self.host_ip,
            self.peer_ip,
            state.host_port,
            state.peer_port,
            state.seq,
            state.ack,
            TcpFlags {
                ack: true,
                ..Default::default()
            },
            u16::MAX - 1,
            &[],
            &[],
        );
        let ip = self.ip_wrap(&tcp);
        let _ = state;
        self.log_packet(&ip)?;
        self.send_packet(ip).await
    }

    /// Send a PSH segment and record it in the unacked queue.
    async fn psh(&mut self, data: Arc<[u8]>, host_port: u16) -> Result<(), std::io::Error> {
        let Some(state) = self.states.get(&host_port) else {
            return Err(std::io::Error::new(
                ErrorKind::NotConnected,
                "not connected",
            ));
        };
        if let ConnectionStatus::Error(e) = state.status {
            return Err(std::io::Error::new(e, "socket error"));
        }
        trace!("psh {} bytes on hp={host_port}", data.len());
        let seq = state.seq;
        let tcp = TcpPacket::create(
            self.host_ip,
            self.peer_ip,
            state.host_port,
            state.peer_port,
            seq,
            state.ack,
            TcpFlags {
                psh: true,
                ack: true,
                ..Default::default()
            },
            u16::MAX - 1,
            &[],
            &data,
        );
        let ip = self.ip_wrap(&tcp);
        let _ = state;

        // Record the segment before the await: the packet is queued either way, so
        // a cancelled flush must not leave it to be sent again under a stale seq.
        if let Some(state) = self.states.get_mut(&host_port) {
            let len = data.len();
            state.bytes_in_flight += len;
            state.unacked.push_back(UnackedSegment {
                seq,
                data,
                sent_at: Instant::now(),
                retries: 0,
            });
            state.seq = state.seq.wrapping_add(len as u32);
        }

        self.log_packet(&ip)?;
        self.send_packet(ip).await
    }

    async fn read_ip_packet(&mut self) -> Result<(u8, Vec<u8>), std::io::Error> {
        self.write_buffer_flush().await?;
        loop {
            let parsed = match self.host_ip {
                IpAddr::V4(_) => Self::try_parse_v4(&self.read_buf[self.head..self.tail]),
                IpAddr::V6(_) => {
                    match Ipv6Packet::parse(&self.read_buf[self.head..self.tail], &self.pcap) {
                        IpParseError::Ok {
                            packet,
                            bytes_consumed,
                        } => IpParseError::Ok {
                            packet: (packet.next_header, packet.payload),
                            bytes_consumed,
                        },
                        IpParseError::NotEnough => IpParseError::NotEnough,
                        IpParseError::Invalid => IpParseError::Invalid,
                    }
                }
            };
            match parsed {
                IpParseError::Ok {
                    packet,
                    bytes_consumed,
                } => {
                    if let Some(pcap) = &self.pcap
                        && matches!(self.host_ip, IpAddr::V4(_))
                    {
                        crate::log_packet(
                            pcap,
                            &self.read_buf[self.head..self.head + bytes_consumed],
                        );
                    }

                    // Consuming a packet is just a cursor bump; no copying.
                    self.head += bytes_consumed;
                    if self.head == self.tail {
                        // Buffer fully drained — reset to the front so the
                        // common case never needs to compact at all.
                        self.head = 0;
                        self.tail = 0;
                    }
                    return Ok(packet);
                }
                IpParseError::NotEnough => {}
                IpParseError::Invalid => {
                    let kind = if matches!(self.host_ip, IpAddr::V4(_)) {
                        "invalid IPv4 packet"
                    } else {
                        "invalid IPv6 packet"
                    };
                    return Err(std::io::Error::new(ErrorKind::InvalidData, kind));
                }
            }

            // Need more bytes. Make room at the tail, moving the partial packet
            // down only when the buffer has actually run out of space.
            if self.tail == self.read_buf.len() {
                if self.head == 0 {
                    // A whole buffer's worth of bytes that still doesn't parse
                    // cannot be a valid packet: `MAX_IP_PACKET` is the largest
                    // either address family can express. Treat it as a framing
                    // error instead of reading into an empty slice, whose
                    // `Ok(0)` would masquerade as the transport closing.
                    return Err(std::io::Error::new(
                        ErrorKind::InvalidData,
                        "oversized IP packet",
                    ));
                }
                self.read_buf.copy_within(self.head..self.tail, 0);
                self.tail -= self.head;
                self.head = 0;
            }

            let n = self.peer.read(&mut self.read_buf[self.tail..]).await?;
            if n == 0 {
                return Err(std::io::Error::new(
                    ErrorKind::UnexpectedEof,
                    "transport closed",
                ));
            }
            self.tail += n;
        }
    }

    /// Inspect the buffer for a complete IPv4 packet. Returns `(protocol,
    /// payload)` and the number of bytes consumed.
    fn try_parse_v4(buf: &[u8]) -> IpParseError<(u8, Vec<u8>)> {
        if buf.len() < 20 {
            return IpParseError::NotEnough;
        }
        if (buf[0] >> 4) != 4 {
            return IpParseError::Invalid;
        }
        let ihl_bytes = ((buf[0] & 0x0F) as usize) * 4;
        let total_length = u16::from_be_bytes([buf[2], buf[3]]) as usize;
        if ihl_bytes < 20 || total_length < ihl_bytes {
            return IpParseError::Invalid;
        }
        if buf.len() < total_length {
            return IpParseError::NotEnough;
        }
        let packet = match Ipv4Packet::parse(&buf[..total_length]) {
            Some(p) => p,
            None => return IpParseError::Invalid,
        };
        IpParseError::Ok {
            packet: (packet.protocol, packet.payload),
            bytes_consumed: total_length,
        }
    }

    fn log_packet(&self, packet: &[u8]) -> Result<(), std::io::Error> {
        if let Some(file) = &self.pcap {
            crate::log_packet(file, packet);
        }
        Ok(())
    }

    fn ip_wrap(&self, packet: &[u8]) -> Vec<u8> {
        self.ip_wrap_proto(packet, ProtocolNumber::Tcp)
    }

    fn ip_wrap_proto(&self, packet: &[u8], protocol: ProtocolNumber) -> Vec<u8> {
        match (self.host_ip, self.peer_ip) {
            (IpAddr::V4(src), IpAddr::V4(dst)) => {
                Ipv4Packet::create(src, dst, protocol, 255, packet)
            }
            (IpAddr::V6(src), IpAddr::V6(dst)) => {
                Ipv6Packet::create(src, dst, protocol, 255, packet)
            }
            _ => panic!("host_ip and peer_ip must be the same IP version"),
        }
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packets::{TcpFlags, TcpPacket};
    use crate::testutil::*;
    use std::net::IpAddr;
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    // ------------------------------------------------------------------
    // Tests
    // ------------------------------------------------------------------

    /// After the RTO elapses without an ACK, the same segment is retransmitted
    /// with the same sequence number.
    #[tokio::test]
    async fn retransmit_fires_after_rto() {
        tokio::time::pause();

        let (adapter_end, test_end) = tokio::io::duplex(1 << 16);
        let (mut test_rx, mut test_tx) = tokio::io::split(test_end);
        let mut adapter = Adapter::new(
            Box::new(TestTransport(adapter_end)),
            IpAddr::V6(HOST_IP),
            IpAddr::V6(PEER_IP),
        );

        let hp = handshake(&mut adapter, &mut test_rx, &mut test_tx).await;

        // Queue and flush data; the adapter sends a PSH segment.
        adapter.queue_send(b"hello", hp).unwrap();
        adapter.write_buffer_flush().await.unwrap();

        let psh1 = read_pkt(&mut test_rx).await;
        assert_eq!(psh1.payload, b"hello");
        let original_seq = psh1.sequence_number;

        // Advance past the initial RTO without ACKing.
        tokio::time::advance(Duration::from_millis(INITIAL_RTO_MS + 1)).await;
        adapter.write_buffer_flush().await.unwrap();

        // The adapter should retransmit the same segment.
        let psh2 = read_pkt(&mut test_rx).await;
        assert_eq!(
            psh2.payload, b"hello",
            "retransmit payload must match original"
        );
        assert_eq!(
            psh2.sequence_number, original_seq,
            "retransmit must reuse the original sequence number"
        );
    }

    /// Advancing through all retry intervals marks the connection as
    /// `Error(TimedOut)` once MAX_RETRIES is exhausted.
    #[tokio::test]
    async fn connection_killed_after_max_retries() {
        tokio::time::pause();

        let (adapter_end, test_end) = tokio::io::duplex(1 << 16);
        let (mut test_rx, mut test_tx) = tokio::io::split(test_end);
        let mut adapter = Adapter::new(
            Box::new(TestTransport(adapter_end)),
            IpAddr::V6(HOST_IP),
            IpAddr::V6(PEER_IP),
        );

        let hp = handshake(&mut adapter, &mut test_rx, &mut test_tx).await;

        adapter.queue_send(b"data", hp).unwrap();
        adapter.write_buffer_flush().await.unwrap();
        read_pkt(&mut test_rx).await; // initial send

        // Drive through MAX_RETRIES retransmits (each with its doubled RTO),
        // then one more check which should kill the connection.
        for i in 0..=MAX_RETRIES {
            let rto = Duration::from_millis(INITIAL_RTO_MS << i.min(6));
            tokio::time::advance(rto + Duration::from_millis(1)).await;
            adapter.write_buffer_flush().await.unwrap();

            if i < MAX_RETRIES {
                // Drain the retransmit so the duplex buffer doesn't fill up.
                read_pkt(&mut test_rx).await;
            }
            // On the final iteration the connection is killed instead of retransmitting.
        }

        assert_eq!(
            adapter.get_status(hp).unwrap(),
            ConnectionStatus::Error(ErrorKind::TimedOut),
            "connection should be Error(TimedOut) after exhausting retries"
        );
    }

    #[tokio::test]
    async fn ack_clears_unacked_queue() {
        tokio::time::pause();

        let (adapter_end, test_end) = tokio::io::duplex(1 << 16);
        let (mut test_rx, mut test_tx) = tokio::io::split(test_end);
        let mut adapter = Adapter::new(
            Box::new(TestTransport(adapter_end)),
            IpAddr::V6(HOST_IP),
            IpAddr::V6(PEER_IP),
        );
        adapter.set_send_window(5);

        let hp = handshake(&mut adapter, &mut test_rx, &mut test_tx).await;

        adapter.queue_send(b"first", hp).unwrap();
        adapter.write_buffer_flush().await.unwrap();
        let psh1 = read_pkt(&mut test_rx).await;
        assert_eq!(psh1.payload, b"first");

        // Queue second chunk; window is full, must be held.
        adapter.queue_send(b"secnd", hp).unwrap();
        adapter.write_buffer_flush().await.unwrap();

        // Nothing should appear on the wire yet.
        let nothing = tokio::time::timeout(Duration::from_millis(10), read_pkt(&mut test_rx)).await;
        assert!(
            nothing.is_err(),
            "second chunk must not be sent while window is full"
        );

        // ACK the first chunk (ack = psh1.seq + len).
        let peer_ack_num = psh1.sequence_number.wrapping_add(psh1.payload.len() as u32);
        adapter
            .process_tcp_packet_from_payload(&tcp_seg(
                hp,
                PEER_ISN + 1,
                peer_ack_num,
                TcpFlags {
                    ack: true,
                    ..Default::default()
                },
                &[],
            ))
            .await
            .unwrap();

        // ACK frees window; second chunk goes out on the next flush.
        adapter.write_buffer_flush().await.unwrap();
        let psh2 = read_pkt(&mut test_rx).await;
        assert_eq!(psh2.payload, b"secnd");
        assert_eq!(
            psh2.sequence_number, peer_ack_num,
            "second segment starts where first left off"
        );
    }

    /// With a window larger than `mss`, multiple segments go out back-to-back
    /// before any ACK is received.
    #[tokio::test]
    async fn sliding_window_sends_multiple_segments() {
        tokio::time::pause();

        let (adapter_end, test_end) = tokio::io::duplex(1 << 16);
        let (mut test_rx, mut test_tx) = tokio::io::split(test_end);
        let mut adapter = Adapter::new(
            Box::new(TestTransport(adapter_end)),
            IpAddr::V6(HOST_IP),
            IpAddr::V6(PEER_IP),
        );
        adapter.set_mss(10);
        adapter.set_send_window(40); // 4 segments worth.

        let hp = handshake(&mut adapter, &mut test_rx, &mut test_tx).await;

        adapter.queue_send(&[b'x'; 35], hp).unwrap();
        adapter.write_buffer_flush().await.unwrap();

        let mut total = 0;
        for _ in 0..4 {
            let pkt = read_pkt(&mut test_rx).await;
            total += pkt.payload.len();
        }
        assert_eq!(total, 35, "all 35 bytes should be on the wire pre-ACK");
    }

    /// `send_window` caps how much can be in flight; data past the cap waits.
    #[tokio::test]
    async fn send_window_caps_in_flight_bytes() {
        tokio::time::pause();

        let (adapter_end, test_end) = tokio::io::duplex(1 << 16);
        let (mut test_rx, mut test_tx) = tokio::io::split(test_end);
        let mut adapter = Adapter::new(
            Box::new(TestTransport(adapter_end)),
            IpAddr::V6(HOST_IP),
            IpAddr::V6(PEER_IP),
        );
        adapter.set_mss(10);
        adapter.set_send_window(20);

        let hp = handshake(&mut adapter, &mut test_rx, &mut test_tx).await;

        adapter.queue_send(&[b'x'; 50], hp).unwrap();
        adapter.write_buffer_flush().await.unwrap();

        // First 20 bytes go out as two 10-byte segments.
        let p1 = read_pkt(&mut test_rx).await;
        let p2 = read_pkt(&mut test_rx).await;
        assert_eq!(p1.payload.len() + p2.payload.len(), 20);

        // The next 30 bytes are blocked behind the window.
        let blocked = tokio::time::timeout(Duration::from_millis(10), read_pkt(&mut test_rx)).await;
        assert!(blocked.is_err(), "must not exceed send_window before ACK");
    }

    /// Our outbound SYN advertises the Window Scale option (RFC 7323).
    #[tokio::test]
    async fn syn_advertises_window_scale() {
        tokio::time::pause();

        let (adapter_end, test_end) = tokio::io::duplex(1 << 16);
        let (mut test_rx, _test_tx) = tokio::io::split(test_end);
        let mut adapter = Adapter::new(
            Box::new(TestTransport(adapter_end)),
            IpAddr::V6(HOST_IP),
            IpAddr::V6(PEER_IP),
        );

        // Drive connect() far enough that the SYN hits the wire.
        let connect_fut = adapter.connect(PEER_PORT);
        let (_unused, syn) = tokio::join!(connect_fut, async { read_pkt(&mut test_rx).await });

        assert!(syn.flags.syn, "first packet must be SYN");
        let shift =
            crate::packets::parse_window_scale(&syn.options).expect("SYN should include WSopt");
        assert_eq!(shift, OUR_WSCALE, "advertised wscale should match constant");
    }

    /// When the peer's SYN-ACK includes a window scale, subsequent window
    /// advertisements are interpreted as `field << peer_wscale`.
    #[tokio::test]
    async fn peer_window_scale_is_honored() {
        tokio::time::pause();

        let (adapter_end, test_end) = tokio::io::duplex(1 << 16);
        let (mut test_rx, mut test_tx) = tokio::io::split(test_end);
        let mut adapter = Adapter::new(
            Box::new(TestTransport(adapter_end)),
            IpAddr::V6(HOST_IP),
            IpAddr::V6(PEER_IP),
        );
        adapter.set_mss(10);
        adapter.set_send_window(1 << 20); // effectively unlimited from our side.

        let peer_wscale = 4u8;
        let peer_raw_window = 2u16; // scaled: 2 << 4 = 32 bytes.

        // Drive connect() while we manually act as the peer.
        let (hp_result, peer_hp) = tokio::join!(adapter.connect(PEER_PORT), async {
            let syn = read_pkt(&mut test_rx).await;
            assert!(syn.flags.syn);
            let hp = syn.source_port;

            // SYN-ACK with WSopt and a tiny scaled window.
            let wscale_opt = crate::packets::window_scale_option(peer_wscale);
            let tcp = TcpPacket::create(
                IpAddr::V6(PEER_IP),
                IpAddr::V6(HOST_IP),
                PEER_PORT,
                hp,
                PEER_ISN,
                syn.sequence_number.wrapping_add(1),
                TcpFlags {
                    syn: true,
                    ack: true,
                    ..Default::default()
                },
                peer_raw_window,
                &wscale_opt,
                &[],
            );
            let ip = crate::packets::Ipv6Packet::create(
                PEER_IP,
                HOST_IP,
                ProtocolNumber::Tcp,
                255,
                &tcp,
            );
            test_tx.write_all(&ip).await.unwrap();

            // Consume the adapter's ACK.
            let _ack = read_pkt(&mut test_rx).await;
            hp
        });
        let hp = hp_result.expect("connect failed");
        assert_eq!(hp, peer_hp);

        // Try to send 100 bytes. With peer_window=32 and mss=10, we expect
        // 3 full segments (30 bytes) plus one short segment (2 bytes) = 32
        // bytes on the wire; the remaining 68 bytes must be held.
        adapter.queue_send(&[b'a'; 100], hp).unwrap();
        adapter.write_buffer_flush().await.unwrap();

        let mut sent = 0;
        while sent < 32 {
            let p = read_pkt(&mut test_rx).await;
            sent += p.payload.len();
            assert!(sent <= 32, "must never exceed peer_window={}", 32);
        }
        assert_eq!(sent, 32);

        let blocked = tokio::time::timeout(Duration::from_millis(10), read_pkt(&mut test_rx)).await;
        assert!(blocked.is_err(), "must not exceed peer's scaled window");
    }

    #[tokio::test]
    async fn out_of_order_packet_dropped() {
        let (adapter_end, test_end) = tokio::io::duplex(1 << 16);
        let (mut test_rx, mut test_tx) = tokio::io::split(test_end);
        let mut adapter = Adapter::new(
            Box::new(TestTransport(adapter_end)),
            IpAddr::V6(HOST_IP),
            IpAddr::V6(PEER_IP),
        );

        let hp = handshake(&mut adapter, &mut test_rx, &mut test_tx).await;

        // After handshake the adapter expects seq = PEER_ISN + 1 from the peer.
        // Send seq = PEER_ISN + 100
        adapter
            .process_tcp_packet_from_payload(&tcp_seg(
                hp,
                PEER_ISN + 100,
                0,
                TcpFlags {
                    psh: true,
                    ack: true,
                    ..Default::default()
                },
                b"ooo",
            ))
            .await
            .unwrap();

        // No data should have been buffered.
        let buffered = adapter.uncache_all(hp).unwrap();
        assert!(
            buffered.is_empty(),
            "out-of-order data must not be buffered"
        );

        // A duplicate ACK for what we do have tells the peer about the gap.
        let dup_ack = read_pkt(&mut test_rx).await;
        assert!(dup_ack.flags.ack);
        assert_eq!(
            dup_ack.acknowledgment_number,
            PEER_ISN + 1,
            "out-of-order packet must be answered with a duplicate ACK"
        );
    }

    /// A duplicate segment (seq < expected, already received) is re-ACKed but
    /// its payload is not buffered a second time.
    #[tokio::test]
    async fn duplicate_packet_reacked_not_buffered() {
        let (adapter_end, test_end) = tokio::io::duplex(1 << 16);
        let (mut test_rx, mut test_tx) = tokio::io::split(test_end);
        let mut adapter = Adapter::new(
            Box::new(TestTransport(adapter_end)),
            IpAddr::V6(HOST_IP),
            IpAddr::V6(PEER_IP),
        );

        let hp = handshake(&mut adapter, &mut test_rx, &mut test_tx).await;

        // Inject the expected data packet.
        let data_seq = PEER_ISN + 1;
        adapter
            .process_tcp_packet_from_payload(&tcp_seg(
                hp,
                data_seq,
                0,
                TcpFlags {
                    psh: true,
                    ack: true,
                    ..Default::default()
                },
                b"hi",
            ))
            .await
            .unwrap();

        // Consume the ACK for the first delivery.
        let ack1 = read_pkt(&mut test_rx).await;
        assert!(ack1.flags.ack);
        assert_eq!(
            ack1.acknowledgment_number,
            data_seq.wrapping_add(2),
            "ACK should cover both bytes"
        );

        // Drain the read buffer so we can check it is not doubled.
        let first_read = adapter.uncache_all(hp).unwrap();
        assert_eq!(first_read, b"hi");

        // Re-inject the same segment (peer retransmit / duplicate).
        adapter
            .process_tcp_packet_from_payload(&tcp_seg(
                hp,
                data_seq,
                0,
                TcpFlags {
                    psh: true,
                    ack: true,
                    ..Default::default()
                },
                b"hi",
            ))
            .await
            .unwrap();

        // Should get a re-ACK with the same acknowledgment number.
        let ack2 = read_pkt(&mut test_rx).await;
        assert!(ack2.flags.ack);
        assert_eq!(
            ack2.acknowledgment_number, ack1.acknowledgment_number,
            "re-ACK must use same ack number as original"
        );

        // Data must NOT have been buffered again.
        let second_read = adapter.uncache_all(hp).unwrap();
        assert!(
            second_read.is_empty(),
            "duplicate payload must not be re-buffered"
        );
    }

    // ------------------------------------------------------------------
    // Non-blocking connect
    // ------------------------------------------------------------------

    /// Local ports must come from the ephemeral range. A port below 1024 can
    /// collide with a well-known listener on the device side of the tunnel.
    #[tokio::test]
    async fn begin_connect_picks_ephemeral_port() {
        let (adapter_end, _test_end) = tokio::io::duplex(1 << 16);
        let mut adapter = Adapter::new(
            Box::new(TestTransport(adapter_end)),
            IpAddr::V6(HOST_IP),
            IpAddr::V6(PEER_IP),
        );

        for _ in 0..512 {
            let hp = adapter.begin_connect(PEER_PORT).unwrap();
            assert!(
                hp >= MIN_EPHEMERAL_PORT,
                "chose reserved local port {hp}, must be >= {MIN_EPHEMERAL_PORT}"
            );
            adapter.close(hp).await.ok();
        }
    }

    /// `begin_connect` queues the SYN and returns without waiting for the peer,
    /// so starting a connect costs the caller no time at all.
    #[tokio::test]
    async fn begin_connect_returns_without_awaiting_peer() {
        tokio::time::pause();

        let (adapter_end, test_end) = tokio::io::duplex(1 << 16);
        let (mut test_rx, _test_tx) = tokio::io::split(test_end);
        let mut adapter = Adapter::new(
            Box::new(TestTransport(adapter_end)),
            IpAddr::V6(HOST_IP),
            IpAddr::V6(PEER_IP),
        );

        let before = Instant::now();
        let hp = adapter.begin_connect(PEER_PORT).unwrap();
        assert_eq!(
            before.elapsed(),
            Duration::ZERO,
            "begin_connect must not await the peer"
        );

        // The SYN is on the outbox; a flush pass puts it on the wire.
        adapter.write_buffer_flush().await.unwrap();
        let syn = read_pkt(&mut test_rx).await;
        assert!(syn.flags.syn, "expected a SYN");
        assert_eq!(syn.source_port, hp);
        assert_eq!(syn.destination_port, PEER_PORT);
    }

    /// An unanswered SYN is retransmitted with exponential back-off and the
    /// connect finally fails with `TimedOut` at the configured deadline — not
    /// before, and not never.
    #[tokio::test]
    async fn unanswered_syn_backs_off_then_times_out() {
        tokio::time::pause();

        let (adapter_end, test_end) = tokio::io::duplex(1 << 18);
        let (mut test_rx, _test_tx) = tokio::io::split(test_end);
        let mut adapter = Adapter::new(
            Box::new(TestTransport(adapter_end)),
            IpAddr::V6(HOST_IP),
            IpAddr::V6(PEER_IP),
        );
        adapter.set_connect_timeout(Duration::from_secs(10));

        let hp = adapter.begin_connect(PEER_PORT).unwrap();
        adapter.write_buffer_flush().await.unwrap();

        // Initial SYN.
        let syn = read_pkt(&mut test_rx).await;
        assert!(syn.flags.syn);
        let isn = syn.sequence_number;

        // Walk the back-off ladder. The wire is deliberately not read inside
        // this loop: under a paused clock a read with nothing buffered would
        // park forever, so the retransmissions are counted from the transport
        // afterwards instead.
        let mut elapsed = Duration::ZERO;
        let step = Duration::from_millis(50);
        let mut outcome = None;
        while elapsed <= Duration::from_secs(11) {
            tokio::time::advance(step).await;
            elapsed += step;

            let outcomes = adapter.poll_connects().await;
            adapter.write_buffer_flush().await.unwrap();

            if let Some(o) = outcomes.into_iter().find(|o| o.host_port == hp) {
                outcome = Some(o);
                break;
            }
        }

        let outcome = outcome.expect("connect never settled within the timeout");
        assert!(
            elapsed >= Duration::from_secs(10),
            "connect gave up after {elapsed:?}, before its 10s deadline"
        );

        // Every SYN the back-off emitted is now sitting in the transport.
        let mut wire = vec![0u8; 1 << 16];
        let n = test_rx.read(&mut wire).await.unwrap();
        let mut retransmits = 0;
        let mut offset = 0;
        while offset < n {
            let plen = u16::from_be_bytes([wire[offset + 4], wire[offset + 5]]) as usize;
            let tcp = TcpPacket::parse(&wire[offset + 40..offset + 40 + plen]).unwrap();
            assert!(tcp.flags.syn, "only SYNs expected while connecting");
            assert_eq!(
                tcp.sequence_number, isn,
                "SYN retransmission must reuse the initial sequence number"
            );
            retransmits += 1;
            offset += 40 + plen;
        }
        // The initial SYN was already consumed above, so these are all retries.
        let err = outcome.result.expect_err("connect should have failed");
        assert_eq!(err.kind(), ErrorKind::TimedOut);
        assert!(
            retransmits >= 3,
            "expected several SYN retransmissions, saw {retransmits}"
        );

        // The failed attempt must leave nothing behind.
        assert!(
            !adapter.states.contains_key(&hp),
            "timed-out connect leaked its connection state"
        );
        assert!(
            !adapter.pending_connects.contains_key(&hp),
            "timed-out connect leaked its pending entry"
        );
        assert!(
            !adapter.has_pending_work(),
            "timed-out connect still reports pending work"
        );
    }

    /// A connect that never gets an answer must not stop the adapter from
    /// serving a connection that is already established. This is the whole
    /// point of the non-blocking handshake: the old code awaited the SYN-ACK
    /// inside the event loop, freezing every other stream for up to 10s.
    #[tokio::test]
    async fn pending_connect_does_not_stall_established_stream() {
        tokio::time::pause();

        let (adapter_end, test_end) = tokio::io::duplex(1 << 18);
        let (mut test_rx, mut test_tx) = tokio::io::split(test_end);
        let mut adapter = Adapter::new(
            Box::new(TestTransport(adapter_end)),
            IpAddr::V6(HOST_IP),
            IpAddr::V6(PEER_IP),
        );

        // A working stream on PEER_PORT.
        let live = handshake(&mut adapter, &mut test_rx, &mut test_tx).await;

        // Start a connect to a port the fake device never answers.
        let dead = adapter.begin_connect(9999).unwrap();
        adapter.write_buffer_flush().await.unwrap();
        let syn = read_pkt(&mut test_rx).await;
        assert!(syn.flags.syn);
        assert_eq!(syn.source_port, dead);

        // While that connect is outstanding, the live stream must still both
        // receive and send.
        test_tx
            .write_all(&peer_ipv6_pkt(
                live,
                PEER_DATA_ISN,
                0,
                TcpFlags {
                    psh: true,
                    ack: true,
                    ..Default::default()
                },
                b"inbound",
            ))
            .await
            .unwrap();
        adapter.process_tcp_packet().await.unwrap();

        let got = adapter.recv(live).await.unwrap();
        assert_eq!(got, b"inbound", "live stream stopped receiving");

        // Its ACK, then its own outbound data.
        let ack = read_pkt(&mut test_rx).await;
        assert!(ack.flags.ack);

        adapter.queue_send(b"outbound", live).unwrap();
        adapter.write_buffer_flush().await.unwrap();
        let psh = read_pkt(&mut test_rx).await;
        assert_eq!(psh.payload, b"outbound", "live stream stopped sending");
        assert_eq!(psh.source_port, live);

        // And the dead connect is still pending, not abandoned.
        assert!(adapter.pending_connects.contains_key(&dead));
    }

    // ------------------------------------------------------------------
    // Clean shutdown
    // ------------------------------------------------------------------

    /// A FIN is end-of-stream, not an error — and anything the peer sent before
    /// it must still reach the reader.
    #[tokio::test]
    async fn peer_fin_delivers_buffered_data_then_clean_eof() {
        let (adapter_end, test_end) = tokio::io::duplex(1 << 16);
        let (mut test_rx, mut test_tx) = tokio::io::split(test_end);
        let mut adapter = Adapter::new(
            Box::new(TestTransport(adapter_end)),
            IpAddr::V6(HOST_IP),
            IpAddr::V6(PEER_IP),
        );

        let hp = handshake(&mut adapter, &mut test_rx, &mut test_tx).await;

        // Data, then a FIN that lines up right behind it.
        test_tx
            .write_all(&peer_ipv6_pkt(
                hp,
                PEER_DATA_ISN,
                0,
                TcpFlags {
                    psh: true,
                    ack: true,
                    ..Default::default()
                },
                b"tail",
            ))
            .await
            .unwrap();
        adapter.process_tcp_packet().await.unwrap();
        let _ack = read_pkt(&mut test_rx).await;

        test_tx
            .write_all(&peer_ipv6_pkt(
                hp,
                PEER_DATA_ISN + 4,
                0,
                TcpFlags {
                    fin: true,
                    ack: true,
                    ..Default::default()
                },
                &[],
            ))
            .await
            .unwrap();
        adapter.process_tcp_packet().await.unwrap();
        let _fin_ack = read_pkt(&mut test_rx).await;

        // The status must stay healthy: a half-close is not a failure.
        assert_eq!(
            adapter.get_status(hp).unwrap(),
            ConnectionStatus::Connected,
            "clean FIN must not mark the connection as errored"
        );

        // Buffered data comes out first...
        let data = adapter.recv(hp).await.unwrap();
        assert_eq!(data, b"tail", "data sent before the FIN was dropped");

        // ...and only then EOF, signalled as an empty read rather than an error.
        assert!(
            adapter.read_exhausted(hp),
            "should be at EOF once the buffer is drained"
        );
        let eof = adapter.recv(hp).await.unwrap();
        assert!(eof.is_empty(), "expected empty read for EOF, got {eof:?}");
    }

    // ------------------------------------------------------------------
    // Receive path
    // ------------------------------------------------------------------

    /// A maximum-size IPv6 packet (40-byte header + 65535-byte payload) must be
    /// delivered, not treated as a dead transport.
    ///
    /// The old receive buffer was a fixed 65536 bytes, which cannot hold all
    /// 65575: the parser kept asking for more, the next `read` got an empty
    /// slice, and its `Ok(0)` was reported as `UnexpectedEof`, tearing down the
    /// entire tunnel.
    #[tokio::test]
    async fn max_size_ipv6_packet_does_not_kill_the_tunnel() {
        let (adapter_end, test_end) = tokio::io::duplex(1 << 18);
        let (mut test_rx, mut test_tx) = tokio::io::split(test_end);
        let mut adapter = Adapter::new(
            Box::new(TestTransport(adapter_end)),
            IpAddr::V6(HOST_IP),
            IpAddr::V6(PEER_IP),
        );

        let hp = handshake(&mut adapter, &mut test_rx, &mut test_tx).await;

        // 20-byte TCP header + payload must total the 16-bit maximum.
        let payload = vec![0x5au8; u16::MAX as usize - 20];
        let pkt = peer_ipv6_pkt(
            hp,
            PEER_DATA_ISN,
            0,
            TcpFlags {
                psh: true,
                ack: true,
                ..Default::default()
            },
            &payload,
        );
        assert_eq!(
            pkt.len(),
            MAX_IP_PACKET,
            "test should build a maximal packet"
        );

        test_tx.write_all(&pkt).await.unwrap();
        adapter
            .process_tcp_packet()
            .await
            .expect("a maximal IPv6 packet must not error the transport");

        let got = adapter.recv(hp).await.unwrap();
        assert_eq!(got.len(), payload.len());
        assert_eq!(got, payload);

        // The tunnel is still usable afterwards.
        let _ack = read_pkt(&mut test_rx).await;
        test_tx
            .write_all(&peer_ipv6_pkt(
                hp,
                PEER_DATA_ISN + payload.len() as u32,
                0,
                TcpFlags {
                    psh: true,
                    ack: true,
                    ..Default::default()
                },
                b"after",
            ))
            .await
            .unwrap();
        adapter.process_tcp_packet().await.unwrap();
        assert_eq!(adapter.recv(hp).await.unwrap(), b"after");
    }

    /// Draining many queued packets must not depend on compacting the buffer
    /// after every one: consuming a packet is a cursor bump, and the bytes move
    /// only when the buffer genuinely runs out of room.
    #[tokio::test]
    async fn many_queued_packets_drain_in_order() {
        let (adapter_end, test_end) = tokio::io::duplex(1 << 18);
        let (mut test_rx, mut test_tx) = tokio::io::split(test_end);
        let mut adapter = Adapter::new(
            Box::new(TestTransport(adapter_end)),
            IpAddr::V6(HOST_IP),
            IpAddr::V6(PEER_IP),
        );

        let hp = handshake(&mut adapter, &mut test_rx, &mut test_tx).await;

        // Enough small packets to wrap past the end of the receive buffer.
        const N: u32 = 200;
        let chunk = vec![7u8; 512];
        let mut batch = Vec::new();
        for i in 0..N {
            batch.extend_from_slice(&peer_ipv6_pkt(
                hp,
                PEER_DATA_ISN + i * chunk.len() as u32,
                0,
                TcpFlags {
                    psh: true,
                    ack: true,
                    ..Default::default()
                },
                &chunk,
            ));
        }
        test_tx.write_all(&batch).await.unwrap();

        let mut total = 0usize;
        // Bounded so a regression that drops packets fails the assertion below
        // instead of spinning here forever.
        for _ in 0..(N as usize * 4) {
            if total >= chunk.len() * N as usize {
                break;
            }
            adapter.process_tcp_packet().await.unwrap();
            total += adapter.recv(hp).await.unwrap().len();
        }
        assert_eq!(
            total,
            chunk.len() * N as usize,
            "every queued packet should have been delivered exactly once"
        );
    }
}
