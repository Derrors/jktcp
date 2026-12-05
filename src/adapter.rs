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

/// Initial retransmission timeout for data, used only until an RTT sample
/// arrives (RFC 6298 §2.1).
///
/// The RFC's 1s is deliberate and matters here: if this starts below the
/// link's real round trip, the very first segment is retransmitted while it is
/// still in flight, and Karn's algorithm then refuses the sample from that
/// segment — so the estimator can never climb to meet a slow link. In practice
/// the handshake already supplies a sample (see `handshake_rtt`), so this is
/// just the floor for the window before that.
const INITIAL_RTO: std::time::Duration = std::time::Duration::from_secs(1);

/// Starting interval for SYN retransmission, which is kept aggressive
/// independently of [`INITIAL_RTO`]: connect latency is user-visible and a SYN
/// costs ~60 bytes, so probing early is worth it.
const INITIAL_SYN_RTO: std::time::Duration = std::time::Duration::from_millis(250);

/// Floor for the computed RTO. RFC 6298 §2.4 suggests 1s, which is far too
/// slow for a tunnel whose round trip is normally under a millisecond; a lower
/// floor recovers from a dropped segment without a visible stall.
const MIN_RTO: std::time::Duration = std::time::Duration::from_millis(200);

/// Ceiling for the computed RTO (RFC 6298 §2.5 allows any value >= 60s, but a
/// stalled tunnel should be noticed sooner than that).
const MAX_RTO: std::time::Duration = std::time::Duration::from_secs(8);

/// Clock granularity `G` from RFC 6298 §2.
const CLOCK_GRANULARITY: std::time::Duration = std::time::Duration::from_millis(1);

/// How long a single segment may go unacknowledged before its connection is
/// declared dead.
///
/// This replaces a fixed ladder of 5 retries at 200ms doubling, which gave up
/// after only ~6.2s. On Wi-Fi that is well inside the range of a normal roaming
/// or power-save stall, so healthy connections were being killed; the budget is
/// now a wall-clock allowance that a slow link can spend as it needs to.
const RETRANSMIT_BUDGET: std::time::Duration = std::time::Duration::from_secs(15);

/// Duplicate ACKs needed before the head segment is resent without waiting for
/// the RTO to expire (RFC 5681 §3.2).
const DUP_ACK_THRESHOLD: u32 = 3;

const OUR_WSCALE: u8 = 8;

/// Default per-connection receive allowance, and the basis for the window we
/// advertise. Overridden via [`Adapter::set_recv_window`].
const DEFAULT_RECV_WINDOW: usize = 256 * 1024;

/// Longest gap between zero-window probes. The persist timer backs off from the
/// connection's RTO up to this.
const MAX_ZWP_INTERVAL: std::time::Duration = std::time::Duration::from_secs(5);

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
    /// When this segment was last put on the wire, for the RTO check.
    sent_at: Instant,
    /// When it was *first* put on the wire. Drives the retransmit budget, so a
    /// segment cannot have its deadline pushed out forever by its own retries,
    /// and gives the RTT sample its start point.
    first_sent_at: Instant,
    retries: u32,
}

impl UnackedSegment {
    /// Whether the connection's RTO has elapsed since this segment was last
    /// sent.
    fn is_timed_out(&self, rto: std::time::Duration) -> bool {
        self.sent_at.elapsed() >= rto
    }

    /// Whether this segment has been outstanding longer than any link should
    /// need, counting from its first transmission.
    fn is_past_budget(&self) -> bool {
        self.first_sent_at.elapsed() >= RETRANSMIT_BUDGET
    }

    /// An RTT sample is only valid for a segment that was never retransmitted:
    /// otherwise there is no way to tell which copy the ACK answered (Karn's
    /// algorithm, RFC 6298 §3).
    fn rtt_sample(&self) -> Option<std::time::Duration> {
        (self.retries == 0).then(|| self.first_sent_at.elapsed())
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
    ///
    /// A connect has no RTT measurement yet, so this ladder starts from
    /// [`INITIAL_SYN_RTO`] rather than the connection's estimated RTO.
    fn syn_rto(&self) -> std::time::Duration {
        (INITIAL_SYN_RTO * 2u32.pow(self.retries.min(6))).min(MAX_RTO)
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

    // --- Round-trip estimation (RFC 6298) ---
    /// Smoothed round-trip time, once a first sample has been taken.
    srtt: Option<std::time::Duration>,
    /// Round-trip time variation.
    rttvar: std::time::Duration,
    /// Current retransmission timeout, derived from `srtt`/`rttvar`.
    rto: std::time::Duration,

    // --- Fast retransmit (RFC 5681) ---
    /// Highest cumulative ACK seen, to recognise duplicates.
    last_ack_seen: u32,
    /// Consecutive duplicate ACKs for `last_ack_seen`.
    dup_acks: u32,

    // --- Persist timer (zero-window probing) ---
    /// When the last zero-window probe went out, if the peer's window is shut.
    zwp_sent_at: Option<Instant>,
    /// Probes sent in the current persist episode, which sets the back-off.
    /// Counted rather than stored as an interval so the gap always derives from
    /// the connection's *current* RTO.
    zwp_probes: u32,

    /// A close was requested. Remaining `write_buffer` bytes still go out, and
    /// the FIN follows once it is empty; no new writes are accepted.
    closing: bool,

    /// The last window we advertised was zero, so the peer has stopped sending
    /// and is waiting to be told when there is room again.
    window_closed: bool,

    /// The MSS the peer announced in its SYN-ACK, if any. Kept per connection
    /// rather than overwriting the adapter-wide `mss`, which would let one
    /// peer's announcement resize segments for every other connection.
    peer_mss: Option<u16>,

    /// Received data that still owes the peer an acknowledgement. Deferred so
    /// a burst of segments is answered with one cumulative ACK instead of one
    /// per packet, and so an outgoing data segment can carry it for free.
    pending_ack: bool,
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
            srtt: None,
            rttvar: std::time::Duration::ZERO,
            rto: INITIAL_RTO,
            last_ack_seen: 0,
            dup_acks: 0,
            zwp_sent_at: None,
            zwp_probes: 0,
            closing: false,
            window_closed: false,
            peer_mss: None,
            pending_ack: false,
        }
    }

    /// True once the peer has half-closed *and* everything they sent has been
    /// handed to the reader. Only then may the reader be shown EOF.
    fn read_exhausted(&self) -> bool {
        self.peer_fin && self.read_buffer.is_empty()
    }

    /// Fold a fresh round-trip measurement into the RTO (RFC 6298 §2.2–2.3).
    fn observe_rtt(&mut self, r: std::time::Duration) {
        match self.srtt {
            None => {
                // First measurement.
                self.srtt = Some(r);
                self.rttvar = r / 2;
            }
            Some(srtt) => {
                let delta = srtt.abs_diff(r);
                self.rttvar = (self.rttvar * 3) / 4 + delta / 4;
                self.srtt = Some((srtt * 7) / 8 + r / 8);
            }
        }
        let srtt = self.srtt.unwrap_or(r);
        self.rto = (srtt + (4 * self.rttvar).max(CLOCK_GRANULARITY)).clamp(MIN_RTO, MAX_RTO);
    }

    /// Double the RTO after a timeout (RFC 6298 §5.5). The backed-off value is
    /// kept until the next valid RTT sample replaces it.
    fn back_off_rto(&mut self) {
        self.rto = (self.rto * 2).min(MAX_RTO);
    }

    /// The peer's window just reopened: stop probing and reset the persist
    /// timer for next time.
    fn clear_persist(&mut self) {
        self.zwp_sent_at = None;
        self.zwp_probes = 0;
    }

    /// Gap before the next zero-window probe: the current RTO, doubling per
    /// probe, capped at [`MAX_ZWP_INTERVAL`] so a long stall costs a probe
    /// every few seconds rather than one per flush.
    fn zwp_interval(&self) -> std::time::Duration {
        (self.rto * 2u32.pow(self.zwp_probes.min(6))).min(MAX_ZWP_INTERVAL)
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
    /// How much un-read data we are willing to hold per connection. This is
    /// what we advertise to the peer, so it is also what stops the peer from
    /// sending more than we can hold.
    recv_window: usize,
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
            recv_window: DEFAULT_RECV_WINDOW,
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

    /// How much unread data to hold per connection, which is also the window
    /// advertised to the peer. Defaults to 256 KiB.
    ///
    /// The advertised value is this allowance minus what is already buffered,
    /// so a reader that stops consuming closes the window and the peer stops
    /// sending. Setting it larger trades memory for throughput on a
    /// high-latency link.
    pub fn set_recv_window(&mut self, window: usize) -> &mut Self {
        self.recv_window = window;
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

    /// The receive window to advertise for `host_port`, already scaled for the
    /// `OUR_WSCALE` factor announced in our SYN.
    ///
    /// Every segment used to carry a hardcoded `u16::MAX - 1`, which with
    /// window scale 8 told the peer it could have ~16 MiB in flight — on a
    /// `read_buffer` that was an unbounded `Vec`. A peer that trusted it could
    /// make us hold 16 MiB per connection with no reader in sight. The window
    /// now reports the space that actually remains.
    /// The scaled window that `buffered` already-received bytes leave free.
    fn window_for(&self, buffered: usize) -> u16 {
        let free = self.recv_window.saturating_sub(buffered);
        // Right-shifting is what the peer undoes with the scale factor. Note
        // that a free window smaller than `1 << OUR_WSCALE` advertises as zero;
        // that is deliberate silly-window avoidance, and the peer's persist
        // timer will probe until real space opens up.
        (free >> OUR_WSCALE).min(u16::MAX as usize) as u16
    }

    /// The window to advertise in a SYN. Window scaling is not yet in effect
    /// for the segment that announces it, so this one is unscaled.
    fn initial_window(&self) -> u16 {
        self.recv_window.min(u16::MAX as usize) as u16
    }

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
                .unwrap_or(INITIAL_SYN_RTO);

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

    /// Tell any peer we had stalled that there is room again.
    ///
    /// A peer sitting on a zero window sends nothing, so it will not learn the
    /// window reopened from an ACK we happen to send later — and the ACK for
    /// an incoming segment is built before the reader has had a chance to
    /// drain, so it still reports zero. Without an explicit update the stall
    /// persists until the peer's own persist timer probes, costing a round trip
    /// (and a backed-off one at that) every time a reader falls behind.
    ///
    /// Call after handing data to readers.
    pub(crate) async fn send_window_updates(&mut self) -> Result<(), std::io::Error> {
        let reopened: Vec<u16> = self
            .states
            .iter()
            .filter(|(_, s)| {
                s.window_closed
                    && s.status == ConnectionStatus::Connected
                    && self.window_for(s.read_buffer.len()) > 0
            })
            .map(|(hp, _)| *hp)
            .collect();

        if reopened.is_empty() {
            return Ok(());
        }
        for hp in reopened {
            debug!("window update on hp={hp}");
            // `queue_ack` recomputes the window and clears the flag.
            self.queue_ack(hp)?;
        }
        self.flush_outbox().await
    }

    /// Shut the whole adapter down in an orderly way: FIN every live
    /// connection, push everything still queued onto the transport, then close
    /// the transport's write side.
    ///
    /// Without this, tearing down the handle dropped the adapter with packets
    /// still sitting in `outbox` — including the FINs — so the peer was left
    /// holding connections open with no indication they had ended.
    pub(crate) async fn shutdown(&mut self) -> Result<(), std::io::Error> {
        let live: Vec<u16> = self.states.keys().copied().collect();
        for hp in live {
            // Best effort: a connection that cannot be closed cleanly must not
            // stop the others from being.
            let _ = self.close(hp).await;
        }
        // Closes deferred behind a shut window still need their FIN out.
        let pending: Vec<u16> = self
            .states
            .iter()
            .filter(|(_, s)| s.closing)
            .map(|(hp, _)| *hp)
            .collect();
        for hp in pending {
            let _ = self.finish_close(hp).await;
        }
        self.flush_outbox().await?;
        self.peer.shutdown().await
    }

    /// Begin an orderly shutdown of `host_port`.
    ///
    /// Anything still queued in `write_buffer` is sent first and the FIN goes
    /// out behind it, carrying the sequence number that follows the last data
    /// byte. The previous implementation removed the connection outright and
    /// sent the FIN immediately, silently discarding whatever the caller had
    /// written but the send window had not yet allowed out.
    ///
    /// If the window cannot take all of it right away, the connection stays in
    /// `closing` and [`Adapter::write_buffer_flush`] finishes the job as the
    /// window opens. A peer that never acknowledges is caught by the
    /// retransmit budget, which clears the buffer and lets the close complete,
    /// so the entry cannot linger indefinitely.
    pub(crate) async fn close(&mut self, host_port: u16) -> Result<(), std::io::Error> {
        // A connect that is still handshaking has no owner once it is closed.
        self.pending_connects.remove(&host_port);

        let Some(state) = self.states.get_mut(&host_port) else {
            return Err(std::io::Error::new(
                ErrorKind::NotConnected,
                "not connected",
            ));
        };
        state.closing = true;

        if state.write_buffer.is_empty() {
            // Nothing outstanding: finish right here, as the old close did.
            self.finish_close(host_port).await
        } else {
            // Deferred. `write_buffer_flush` sends the FIN once the window has
            // let the rest of the data out. Deliberately not calling the flush
            // from here: it reaps dropped connections through `close`, so the
            // two would recurse into each other.
            Ok(())
        }
    }

    /// Send the FIN for a closing connection and drop its state. Only called
    /// once `write_buffer` is empty, so the FIN's sequence number is correct.
    async fn finish_close(&mut self, host_port: u16) -> Result<(), std::io::Error> {
        let Some(state) = self.states.remove(&host_port) else {
            return Ok(());
        };
        let window = self.window_for(state.read_buffer.len());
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
            window,
            &[],
            &[],
        );
        let ip = self.ip_wrap(&tcp);
        self.log_packet(&ip)?;
        self.send_packet(ip).await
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
            Some(s) if s.closing => Err(std::io::Error::new(
                ErrorKind::BrokenPipe,
                "connection is closing",
            )),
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

    // `uncache_all` used to live here. `deliver` now takes a bounded chunk via
    // `uncache` instead: handing over the entire buffer unconditionally is what
    // defeated the advertised window, since the buffer was always left empty
    // however far behind the reader was.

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

    /// Whether this connection is still holding received data that has not
    /// been handed to its reader.
    pub(crate) fn has_buffered(&self, host_port: u16) -> bool {
        self.states
            .get(&host_port)
            .is_some_and(|s| !s.read_buffer.is_empty())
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

    /// Queue an IP packet without touching the transport.
    ///
    /// Senders on a hot path use this and let one `flush_outbox` cover the
    /// whole batch. Flushing per packet meant a `write` + `flush` syscall pair
    /// for every MSS-sized segment and every ACK.
    fn queue_packet(&mut self, ip: Vec<u8>) {
        self.outbox.push_back(ip);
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
                    // A close waiting on the send buffer, and a shut peer
                    // window that still needs probing, both need the flush
                    // loop to keep being called.
                    || s.closing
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
                    // Never send a segment larger than the peer said it can
                    // take, nor larger than our own transport allows.
                    let mss = match state.peer_mss {
                        Some(peer) => self.mss.min(peer as usize),
                        None => self.mss,
                    };
                    let n = state.write_buffer.len().min(mss).min(remaining);
                    if n == 0 {
                        break;
                    }
                    let v: Vec<u8> = state.write_buffer.iter().take(n).copied().collect();
                    Arc::from(v)
                };

                let chunk_len = chunk.len();
                if self.queue_psh(chunk, hp).is_err() {
                    break;
                }
                if let Some(state) = self.states.get_mut(&hp) {
                    state.write_buffer.drain(..chunk_len);
                }
            }

            // The window may be shut rather than merely full. Probe it, or
            // nothing will ever reopen it.
            self.check_persist(hp).await?;
        }

        // Connections whose close was waiting on the send buffer can now
        // finish: the FIN follows the last data byte it managed to send.
        let finishing: Vec<u16> = self
            .states
            .iter()
            .filter(|(_, s)| s.closing && s.write_buffer.is_empty())
            .map(|(hp, _)| *hp)
            .collect();
        for hp in finishing {
            self.finish_close(hp).await?;
        }

        // Reap connections that were dropped while we had the lock.
        let dropped: Vec<u16> = self.dropped.drain(..).collect();
        for hp in dropped {
            if self.states.contains_key(&hp) {
                self.close(hp).await.ok();
            }
        }

        // Any acknowledgement that no outgoing segment happened to carry.
        let owing: Vec<u16> = self
            .states
            .iter()
            .filter(|(_, s)| s.pending_ack)
            .map(|(hp, _)| *hp)
            .collect();
        for hp in owing {
            self.queue_ack(hp)?;
        }

        // One flush for everything queued above: the whole window's worth of
        // segments, the retransmissions, the probes, the FINs and the ACKs.
        // Previously each of those wrote and flushed the transport
        // individually, so a full send window cost a syscall pair per MSS.
        self.flush_outbox().await
    }

    /// Probe a peer whose receive window has closed (the TCP persist timer).
    ///
    /// Without this the connection deadlocks permanently: the flush loop caps
    /// sending at `min(send_window, peer_window)`, so a `peer_window` of 0
    /// makes the cap 0 and nothing is ever sent again. `peer_window` is only
    /// refreshed by an inbound segment, and the peer — correctly — sends
    /// nothing while it waits for us to probe. Both sides then wait forever.
    ///
    /// The probe is one byte of the next unsent data, deliberately *not*
    /// recorded in `unacked` and without advancing `seq`. The peer must answer
    /// it with its current window: either it drops the byte (window still
    /// closed) or accepts it, in which case the normal flush path sends that
    /// byte again later and the peer discards the duplicate. Keeping the probe
    /// out of `unacked` also keeps it out of [`RETRANSMIT_BUDGET`], matching
    /// TCP's rule that a connection in persist state does not time out — a
    /// reader that stays blocked for a minute must not kill the connection.
    async fn check_persist(&mut self, host_port: u16) -> Result<(), std::io::Error> {
        let probe = {
            let Some(state) = self.states.get(&host_port) else {
                return Ok(());
            };
            // Only probe when the window is actually shut and we have something
            // waiting for it.
            if state.peer_window != 0
                || state.write_buffer.is_empty()
                || state.status != ConnectionStatus::Connected
            {
                return Ok(());
            }
            let due = match state.zwp_sent_at {
                None => true,
                Some(at) => at.elapsed() >= state.zwp_interval(),
            };
            if !due {
                return Ok(());
            }
            state.write_buffer.front().copied()
        };

        let Some(byte) = probe else {
            return Ok(());
        };

        let (seq, ack, window) = {
            let Some(state) = self.states.get_mut(&host_port) else {
                return Ok(());
            };
            state.zwp_sent_at = Some(Instant::now());
            state.zwp_probes = state.zwp_probes.saturating_add(1);
            (state.seq, state.ack, state.read_buffer.len())
        };
        let window = self.window_for(window);

        debug!("zero-window probe on hp={host_port}");
        let Some(state) = self.states.get(&host_port) else {
            return Ok(());
        };
        let tcp = TcpPacket::create(
            self.host_ip,
            self.peer_ip,
            state.host_port,
            state.peer_port,
            seq,
            ack,
            TcpFlags {
                psh: true,
                ack: true,
                ..Default::default()
            },
            window,
            &[],
            &[byte],
        );
        let ip = self.ip_wrap(&tcp);
        self.log_packet(&ip)?;
        self.queue_packet(ip);
        Ok(())
    }

    /// Check every connection for timed-out unacked segments. Retransmit the
    /// oldest in-flight segment and back the RTO off; kill the connection once
    /// a segment has been outstanding for [`RETRANSMIT_BUDGET`]. Head-only
    /// retransmit suffices because TCP's cumulative ACK semantics cause the
    /// peer to ACK everything they have once the missing piece arrives.
    ///
    /// The timeout is the connection's own measured RTO rather than a fixed
    /// ladder, and the give-up point is wall-clock rather than a retry count.
    /// The old scheme died after 5 retries at 200ms doubling — about 6.2s —
    /// which a normal Wi-Fi power-save or roaming stall exceeds routinely.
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
                    // The budget is checked before the RTO, not inside it.
                    // Nesting the two means the give-up point can only be
                    // noticed when a retransmission happens to be due, and
                    // once the RTO has backed off to `MAX_RTO` those are
                    // sparse: a 15s budget would not be acted on until ~20s.
                    Some(seg) if seg.is_past_budget() => Action::Kill,
                    Some(seg) if seg.is_timed_out(state.rto) => Action::Retransmit {
                        seq: seg.seq,
                        data: seg.data.clone(),
                    },
                    _ => Action::None,
                },
                None => Action::None,
            };

            match action {
                Action::Kill => {
                    warn!("hp={hp} unacknowledged for {RETRANSMIT_BUDGET:?}; closing");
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
                    if let Some(state) = self.states.get_mut(&hp) {
                        // RFC 6298 §5.5: back off on every RTO expiry. The
                        // backed-off value stands until a fresh RTT sample
                        // replaces it, and Karn's algorithm means no sample can
                        // come from a segment we are about to retransmit.
                        state.back_off_rto();
                        if let Some(seg) = state.unacked.front_mut() {
                            seg.retries += 1;
                            seg.sent_at = Instant::now();
                        }
                    }

                    let ip = {
                        let Some(state) = self.states.get(&hp) else {
                            continue;
                        };
                        let window = self.window_for(state.read_buffer.len());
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
                            window,
                            &[],
                            &data,
                        );
                        self.ip_wrap(&tcp)
                    };

                    self.log_packet(&ip)?;
                    self.queue_packet(ip);
                }
                Action::None => {}
            }
        }

        Ok(())
    }

    // -----------------------------------------------------------------------
    // Packet processing
    // -----------------------------------------------------------------------

    /// Process every complete packet already sitting in the receive buffer,
    /// without ever awaiting the transport.
    ///
    /// Reads routinely deliver several segments at once; draining them in one
    /// go is what lets a burst be answered with a single cumulative ACK.
    async fn process_buffered_packets(&mut self) -> Result<(), std::io::Error> {
        loop {
            let Some((protocol, payload)) = self.take_buffered_packet()? else {
                return Ok(());
            };
            match protocol {
                p if p == ProtocolNumber::Tcp as u8 => {
                    self.process_tcp_packet_from_payload(&payload).await?;
                }
                p if p == ProtocolNumber::Udp as u8 => self.process_udp_packet(&payload),
                _ => {}
            }
        }
    }

    pub(crate) async fn process_tcp_packet(&mut self) -> Result<(), std::io::Error> {
        tokio::select! {
            ip_packet = self.read_ip_packet() => {
                let (protocol, payload) = ip_packet?;
                match protocol {
                    p if p == ProtocolNumber::Tcp as u8 => {
                        self.process_tcp_packet_from_payload(&payload).await?;
                    }
                    p if p == ProtocolNumber::Udp as u8 => {
                        self.process_udp_packet(&payload);
                    }
                    _ => {}
                }
                // A single transport read usually yields several segments, so
                // handle everything already buffered before answering. One
                // cumulative ACK then covers the whole burst.
                self.process_buffered_packets().await?;
                self.flush_acks().await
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

    /// Apply one inbound TCP segment to its connection's state.
    ///
    /// Does **not** acknowledge it: the segment only records that an
    /// acknowledgement is owed. The caller is responsible for
    /// [`Adapter::flush_acks`] once it has processed everything available, so
    /// a burst is answered with a single cumulative ACK.
    async fn process_tcp_packet_from_payload(
        &mut self,
        payload: &[u8],
    ) -> Result<(), std::io::Error> {
        let res = TcpPacket::parse(payload)?;
        let mut owe_ack = false;
        let mut fast_retransmit = None;
        // Copied out because the borrow of `self.states` below is mutable.
        let recv_window = self.recv_window;
        // The SYN -> SYN-ACK round trip is a perfectly good first RTT sample,
        // and taking it means the very first data segment already has an RTO
        // sized for the link instead of a constant. Only valid if the SYN was
        // never retransmitted (Karn's algorithm).
        let handshake_rtt = self
            .pending_connects
            .get(&res.destination_port)
            .filter(|p| p.retries == 0)
            .map(|p| p.started.elapsed());

        if let Some(state) = self.states.get_mut(&res.destination_port) {
            // ------------------------------------------------------------------
            // ACK processing: advance the unacked window.
            // The peer's acknowledgment_number is the next seq they expect from us,
            // so any segment with (seg.seq + seg.len) <= ack_num has been received.
            // ------------------------------------------------------------------
            if res.flags.ack {
                let ack_num = res.acknowledgment_number;
                let mut rtt_sample = None;
                let mut advanced = false;
                while let Some(seg) = state.unacked.front() {
                    let seg_end = seg.seq.wrapping_add(seg.data.len() as u32);
                    if seq_lte(seg_end, ack_num) {
                        let popped = state.unacked.pop_front().unwrap();
                        state.bytes_in_flight =
                            state.bytes_in_flight.saturating_sub(popped.data.len());
                        // Karn's algorithm: only segments that were never
                        // retransmitted yield a usable sample.
                        if let Some(r) = popped.rtt_sample() {
                            rtt_sample = Some(r);
                        }
                        advanced = true;
                    } else {
                        break;
                    }
                }

                if let Some(r) = rtt_sample {
                    state.observe_rtt(r);
                }

                // ----------------------------------------------------------
                // Fast retransmit (RFC 5681 §3.2): three ACKs for the same
                // sequence number mean a segment was lost but later ones got
                // through, so resend the head now instead of sitting out the
                // whole RTO.
                // ----------------------------------------------------------
                if advanced || !matches!(state.status, ConnectionStatus::Connected) {
                    state.dup_acks = 0;
                    state.last_ack_seen = ack_num;
                } else if ack_num == state.last_ack_seen
                    && res.payload.is_empty()
                    && !res.flags.fin
                    && !state.unacked.is_empty()
                {
                    state.dup_acks += 1;
                    if state.dup_acks == DUP_ACK_THRESHOLD {
                        state.dup_acks = 0;
                        if let Some(seg) = state.unacked.front_mut() {
                            seg.retries += 1;
                            seg.sent_at = Instant::now();
                            fast_retransmit =
                                Some((res.destination_port, seg.seq, seg.data.clone()));
                        }
                    }
                }
            }

            // Update peer's advertised receive window
            if !(res.flags.syn) {
                let shift = state.peer_wscale.unwrap_or(0);
                state.peer_window = (res.window_size as u32) << shift;
                if state.peer_window > 0 {
                    // The window reopened; stop the persist timer.
                    state.clear_persist();
                }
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
                        if let Some(r) = handshake_rtt {
                            state.observe_rtt(r);
                        }
                        state.peer_wscale = crate::packets::parse_window_scale(&res.options);
                        state.peer_mss = crate::packets::parse_mss(&res.options);
                        let shift = state.peer_wscale.unwrap_or(0);
                        state.peer_window = (res.window_size as u32) << shift;
                        owe_ack = true;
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
                        owe_ack = true;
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
                            // Accept only what the window we advertised
                            // actually has room for. A peer that overruns it
                            // gets the excess re-sent later rather than making
                            // us buffer without limit; `ack` advances only
                            // over the bytes we kept, so the peer knows
                            // exactly where to resume.
                            let fresh = &res.payload[skip..];
                            let room = recv_window.saturating_sub(state.read_buffer.len());
                            let taken = fresh.len().min(room);
                            if taken < fresh.len() {
                                debug!(
                                    "receive window full on hp={}: kept {taken} of {} bytes",
                                    res.destination_port,
                                    fresh.len()
                                );
                            }
                            state.read_buffer.extend(&fresh[..taken]);
                            state.ack = state.ack.wrapping_add(taken as u32);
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
                        owe_ack = true;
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
                        owe_ack = true;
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

        // Resend the head segment straight away when three duplicate ACKs said
        // it was lost, rather than waiting out the RTO. Done here, outside the
        // borrow of `states` above.
        if let Some((hp, seq, data)) = fast_retransmit {
            debug!("fast retransmit of {} bytes on hp={hp}", data.len());
            let ip = {
                let Some(state) = self.states.get(&hp) else {
                    return Ok(());
                };
                let window = self.window_for(state.read_buffer.len());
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
                    window,
                    &[],
                    &data,
                );
                self.ip_wrap(&tcp)
            };
            self.log_packet(&ip)?;
            self.queue_packet(ip);
        }

        if owe_ack && let Some(state) = self.states.get_mut(&res.destination_port) {
            state.pending_ack = true;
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
        // Advertise window scaling so the peer can scale its window field, and
        // our MSS so it does not fall back to the 536-byte default.
        let mut options = Vec::with_capacity(8);
        options.extend_from_slice(&crate::packets::mss_option(
            self.mss.min(u16::MAX as usize) as u16
        ));
        options.extend_from_slice(&crate::packets::window_scale_option(OUR_WSCALE));
        // Options must be padded to a 4-byte boundary.
        while options.len() % 4 != 0 {
            options.push(1); // NOP
        }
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
            self.initial_window(),
            &options,
            &[],
        );
        let ip = self.ip_wrap(&tcp);
        self.log_packet(&ip)?;
        self.outbox.push_back(ip);
        Ok(())
    }

    /// Queue a bare ACK for `host_port`. Does not touch the transport.
    fn queue_ack(&mut self, host_port: u16) -> Result<(), std::io::Error> {
        let buffered = match self.states.get(&host_port) {
            Some(s) => s.read_buffer.len(),
            None => {
                return Err(std::io::Error::new(
                    ErrorKind::NotConnected,
                    "not connected",
                ));
            }
        };
        let window = self.window_for(buffered);
        if let Some(s) = self.states.get_mut(&host_port) {
            s.window_closed = window == 0;
        }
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
            window,
            &[],
            &[],
        );
        let ip = self.ip_wrap(&tcp);
        let _ = state;
        self.log_packet(&ip)?;
        if let Some(s) = self.states.get_mut(&host_port) {
            s.pending_ack = false;
        }
        self.queue_packet(ip);
        Ok(())
    }

    /// Queue one cumulative ACK for every connection that owes the peer an
    /// acknowledgement, then put them all on the wire together.
    ///
    /// Answering each inbound segment individually, as the previous code did,
    /// cost an ACK packet plus a `write`/`flush` pair per packet received. A
    /// bulk transfer typically arrives several segments to a `read`, and TCP's
    /// cumulative ACKs mean one answer covers all of them.
    pub(crate) async fn flush_acks(&mut self) -> Result<(), std::io::Error> {
        let owing: Vec<u16> = self
            .states
            .iter()
            .filter(|(_, s)| s.pending_ack)
            .map(|(hp, _)| *hp)
            .collect();
        for hp in owing {
            self.queue_ack(hp)?;
        }
        // Always flush, even with no ACK owed: processing a segment can queue
        // other packets — a fast retransmit, most notably — and returning
        // early here would leave them sitting in the outbox.
        self.flush_outbox().await
    }

    /// Send a PSH segment and record it in the unacked queue.
    fn queue_psh(&mut self, data: Arc<[u8]>, host_port: u16) -> Result<(), std::io::Error> {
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
        let window = self.window_for(state.read_buffer.len());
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
            window,
            &[],
            &data,
        );
        let ip = self.ip_wrap(&tcp);
        let _ = state;

        if let Some(state) = self.states.get_mut(&host_port) {
            let len = data.len();
            state.bytes_in_flight += len;
            let now = Instant::now();
            state.unacked.push_back(UnackedSegment {
                seq,
                data,
                sent_at: now,
                first_sent_at: now,
                retries: 0,
            });
            state.seq = state.seq.wrapping_add(len as u32);
            // This segment carries `state.ack`, so it settles any outstanding
            // acknowledgement for free — no separate ACK packet needed.
            state.pending_ack = false;
        }

        self.log_packet(&ip)?;
        self.queue_packet(ip);
        Ok(())
    }

    /// Take one complete packet out of the receive buffer, if there is one.
    ///
    /// Never awaits, so it is safe to call in a loop to drain whatever a
    /// single transport read delivered. `Ok(None)` means more bytes are
    /// needed.
    fn take_buffered_packet(&mut self) -> Result<Option<(u8, Vec<u8>)>, std::io::Error> {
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
                    crate::log_packet(pcap, &self.read_buf[self.head..self.head + bytes_consumed]);
                }

                // Consuming a packet is just a cursor bump; no copying.
                self.head += bytes_consumed;
                if self.head == self.tail {
                    // Buffer fully drained — reset to the front so the common
                    // case never needs to compact at all.
                    self.head = 0;
                    self.tail = 0;
                }
                Ok(Some(packet))
            }
            IpParseError::NotEnough => Ok(None),
            IpParseError::Invalid => {
                let kind = if matches!(self.host_ip, IpAddr::V4(_)) {
                    "invalid IPv4 packet"
                } else {
                    "invalid IPv6 packet"
                };
                Err(std::io::Error::new(ErrorKind::InvalidData, kind))
            }
        }
    }

    async fn read_ip_packet(&mut self) -> Result<(u8, Vec<u8>), std::io::Error> {
        self.write_buffer_flush().await?;
        loop {
            if let Some(packet) = self.take_buffered_packet()? {
                return Ok(packet);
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
        tokio::time::advance(INITIAL_RTO + Duration::from_millis(1)).await;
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

    /// An unacknowledged segment keeps being retransmitted for the whole
    /// [`RETRANSMIT_BUDGET`] before the connection is given up on — and
    /// crucially *not* before.
    ///
    /// The old rule was a count: 5 retries over a doubling 200ms ladder, so a
    /// connection died after roughly 6.2s. A Wi-Fi power-save or roaming stall
    /// routinely exceeds that, which killed healthy connections; this test
    /// pins the connection as still alive well past the old deadline.
    #[tokio::test]
    async fn connection_survives_past_the_old_retry_ladder_then_times_out() {
        tokio::time::pause();

        let (adapter_end, test_end) = tokio::io::duplex(1 << 18);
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

        // Never ACK. Step forward and keep flushing so retransmissions fire.
        let step = Duration::from_millis(100);
        let mut elapsed = Duration::ZERO;
        let mut died_at = None;
        // The old ladder gave up here; the connection must outlive it.
        let old_ladder = Duration::from_millis(6_200);
        let mut alive_past_old_ladder = false;

        while elapsed < RETRANSMIT_BUDGET + Duration::from_secs(2) {
            tokio::time::advance(step).await;
            elapsed += step;
            adapter.write_buffer_flush().await.unwrap();

            let status = adapter.get_status(hp).unwrap();
            if elapsed >= old_ladder && status == ConnectionStatus::Connected {
                alive_past_old_ladder = true;
            }
            if let ConnectionStatus::Error(kind) = status {
                assert_eq!(kind, ErrorKind::TimedOut);
                died_at = Some(elapsed);
                break;
            }
        }

        assert!(
            alive_past_old_ladder,
            "connection was killed before {old_ladder:?}, the old retry ladder's deadline"
        );
        let died_at = died_at.expect("connection should eventually time out");
        assert!(
            died_at >= RETRANSMIT_BUDGET,
            "gave up after {died_at:?}, before the {RETRANSMIT_BUDGET:?} budget"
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
        let buffered = adapter.uncache(usize::MAX, hp).unwrap();
        assert!(
            buffered.is_empty(),
            "out-of-order data must not be buffered"
        );

        adapter.flush_acks().await.unwrap();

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
        adapter.flush_acks().await.unwrap();

        // Consume the ACK for the first delivery.
        let ack1 = read_pkt(&mut test_rx).await;
        assert!(ack1.flags.ack);
        assert_eq!(
            ack1.acknowledgment_number,
            data_seq.wrapping_add(2),
            "ACK should cover both bytes"
        );

        // Drain the read buffer so we can check it is not doubled.
        let first_read = adapter.uncache(usize::MAX, hp).unwrap();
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
        adapter.flush_acks().await.unwrap();

        // Should get a re-ACK with the same acknowledgment number.
        let ack2 = read_pkt(&mut test_rx).await;
        assert!(ack2.flags.ack);
        assert_eq!(
            ack2.acknowledgment_number, ack1.acknowledgment_number,
            "re-ACK must use same ack number as original"
        );

        // Data must NOT have been buffered again.
        let second_read = adapter.uncache(usize::MAX, hp).unwrap();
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

    // ------------------------------------------------------------------
    // Flow control: persist timer
    // ------------------------------------------------------------------

    /// A peer whose receive window has closed must be probed until it reopens.
    ///
    /// Without a persist timer this deadlocks forever: the flush loop caps
    /// sending at `min(send_window, peer_window)`, so a zero `peer_window`
    /// makes the cap zero and nothing more is ever sent; `peer_window` only
    /// refreshes on an inbound segment, and the peer sends nothing while it
    /// waits to be probed.
    #[tokio::test]
    async fn zero_window_is_probed_and_reopens() {
        tokio::time::pause();

        let (adapter_end, test_end) = tokio::io::duplex(1 << 18);
        let (mut test_rx, mut test_tx) = tokio::io::split(test_end);
        let mut adapter = Adapter::new(
            Box::new(TestTransport(adapter_end)),
            IpAddr::V6(HOST_IP),
            IpAddr::V6(PEER_IP),
        );

        let hp = handshake(&mut adapter, &mut test_rx, &mut test_tx).await;

        // Shut the peer's window before anything is queued.
        test_tx.write_all(&peer_ack_win(hp, 0, 0)).await.unwrap();
        adapter.process_tcp_packet().await.unwrap();

        adapter.queue_send(b"blocked", hp).unwrap();
        adapter.write_buffer_flush().await.unwrap();

        // Nothing may be sent into a closed window except a probe, which must
        // be exactly one byte.
        let probe = read_pkt(&mut test_rx).await;
        assert_eq!(
            probe.payload.len(),
            1,
            "a zero-window probe carries a single byte"
        );
        assert_eq!(probe.payload[0], b'b', "probe should carry the next byte");
        let probe_seq = probe.sequence_number;

        // The probe backs off rather than firing on every flush.
        tokio::time::advance(Duration::from_millis(50)).await;
        adapter.write_buffer_flush().await.unwrap();
        tokio::time::advance(Duration::from_millis(600)).await;
        adapter.write_buffer_flush().await.unwrap();

        let probe2 = read_pkt(&mut test_rx).await;
        assert_eq!(
            probe2.sequence_number, probe_seq,
            "a probe must not consume a sequence number"
        );
        assert_eq!(probe2.payload.len(), 1);

        // Reopen the window; the queued data must now flow in full.
        test_tx
            .write_all(&peer_ack_win(hp, probe_seq, 4096))
            .await
            .unwrap();
        adapter.process_tcp_packet().await.unwrap();
        adapter.write_buffer_flush().await.unwrap();

        let data = read_pkt(&mut test_rx).await;
        assert_eq!(
            data.payload, b"blocked",
            "queued data should go out once the window reopens"
        );
        assert_eq!(
            data.sequence_number, probe_seq,
            "data must start at the sequence number the probe did not consume"
        );
    }

    /// A long zero-window stall is a reader being slow, not a broken link, so
    /// it must not count against the retransmit budget.
    ///
    /// This is why the probe is deliberately kept out of `unacked`: a probe
    /// recorded there would age past [`RETRANSMIT_BUDGET`] and kill a perfectly
    /// healthy connection whose peer simply had not read yet.
    #[tokio::test]
    async fn zero_window_stall_does_not_kill_the_connection() {
        tokio::time::pause();

        let (adapter_end, test_end) = tokio::io::duplex(1 << 18);
        let (mut test_rx, mut test_tx) = tokio::io::split(test_end);
        let mut adapter = Adapter::new(
            Box::new(TestTransport(adapter_end)),
            IpAddr::V6(HOST_IP),
            IpAddr::V6(PEER_IP),
        );

        let hp = handshake(&mut adapter, &mut test_rx, &mut test_tx).await;
        test_tx.write_all(&peer_ack_win(hp, 0, 0)).await.unwrap();
        adapter.process_tcp_packet().await.unwrap();
        adapter.queue_send(b"blocked", hp).unwrap();

        // Well past the budget, probing all the while.
        let mut elapsed = Duration::ZERO;
        let limit = RETRANSMIT_BUDGET * 3;
        while elapsed < limit {
            tokio::time::advance(Duration::from_millis(500)).await;
            elapsed += Duration::from_millis(500);
            adapter.write_buffer_flush().await.unwrap();
        }

        assert_eq!(
            adapter.get_status(hp).unwrap(),
            ConnectionStatus::Connected,
            "a closed peer window must not time the connection out"
        );
    }

    // ------------------------------------------------------------------
    // Flow control: retransmission
    // ------------------------------------------------------------------

    /// Three duplicate ACKs mean a segment was lost while later ones arrived,
    /// so the head is resent at once instead of waiting out the RTO.
    #[tokio::test]
    async fn three_dup_acks_trigger_fast_retransmit() {
        tokio::time::pause();

        let (adapter_end, test_end) = tokio::io::duplex(1 << 18);
        let (mut test_rx, mut test_tx) = tokio::io::split(test_end);
        let mut adapter = Adapter::new(
            Box::new(TestTransport(adapter_end)),
            IpAddr::V6(HOST_IP),
            IpAddr::V6(PEER_IP),
        );

        let hp = handshake(&mut adapter, &mut test_rx, &mut test_tx).await;

        adapter.queue_send(b"payload", hp).unwrap();
        adapter.write_buffer_flush().await.unwrap();
        let sent = read_pkt(&mut test_rx).await;
        assert_eq!(sent.payload, b"payload");
        let lost_seq = sent.sequence_number;

        // Three ACKs that do not advance: the peer keeps asking for `lost_seq`.
        for i in 0..DUP_ACK_THRESHOLD {
            test_tx
                .write_all(&peer_ack_win(hp, lost_seq, 4096))
                .await
                .unwrap();
            adapter.process_tcp_packet().await.unwrap();

            if i + 1 < DUP_ACK_THRESHOLD {
                // Not yet — the RTO has not elapsed and only two dups are in.
                assert!(
                    tokio::time::timeout(Duration::ZERO, read_pkt(&mut test_rx))
                        .await
                        .is_err(),
                    "retransmitted after only {} duplicate ACKs",
                    i + 1
                );
            }
        }

        // No time has passed, so this can only be the fast retransmit.
        let again = read_pkt(&mut test_rx).await;
        assert_eq!(again.payload, b"payload");
        assert_eq!(
            again.sequence_number, lost_seq,
            "fast retransmit must reuse the lost segment's sequence number"
        );
    }

    /// The RTO is sized from the measured round trip, seeded by the handshake,
    /// instead of a fixed ladder.
    ///
    /// On a link whose round trip is ~1s, a hardcoded 200ms first retransmit
    /// fires while the original segment is still perfectly in flight. That
    /// wastes bandwidth, and because Karn's algorithm refuses RTT samples from
    /// retransmitted segments, the estimator could never climb to meet the
    /// link — so the mistake repeats on every segment. Taking the SYN ->
    /// SYN-ACK round trip as the first sample avoids the trap entirely.
    #[tokio::test]
    async fn rto_seeded_from_handshake_avoids_premature_retransmit() {
        tokio::time::pause();

        let (adapter_end, test_end) = tokio::io::duplex(1 << 18);
        let (mut test_rx, mut test_tx) = tokio::io::split(test_end);
        let mut adapter = Adapter::new(
            Box::new(TestTransport(adapter_end)),
            IpAddr::V6(HOST_IP),
            IpAddr::V6(PEER_IP),
        );

        // Hand-run the handshake so the link's round trip is ~1s. The shared
        // helper completes instantly, which would seed an RTT of zero.
        let hp = adapter.begin_connect(PEER_PORT).unwrap();
        adapter.write_buffer_flush().await.unwrap();
        let syn = read_pkt(&mut test_rx).await;
        assert!(syn.flags.syn);

        tokio::time::advance(Duration::from_millis(1000)).await;
        test_tx
            .write_all(&peer_ipv6_pkt(
                hp,
                PEER_ISN,
                syn.sequence_number.wrapping_add(1),
                TcpFlags {
                    syn: true,
                    ack: true,
                    ..Default::default()
                },
                &[],
            ))
            .await
            .unwrap();
        adapter.process_tcp_packet().await.unwrap();
        let settled = adapter.poll_connects().await;
        assert!(
            settled
                .iter()
                .any(|o| o.host_port == hp && o.result.is_ok()),
            "handshake should have completed"
        );
        let _ack = read_pkt(&mut test_rx).await;

        // Send a segment and wait well past the old 200ms ladder, but inside
        // the RTO that a 1s round trip implies.
        adapter.queue_send(b"payload", hp).unwrap();
        adapter.write_buffer_flush().await.unwrap();
        let sent = read_pkt(&mut test_rx).await;
        assert_eq!(sent.payload, b"payload");

        tokio::time::advance(Duration::from_millis(500)).await;
        adapter.write_buffer_flush().await.unwrap();

        assert!(
            tokio::time::timeout(Duration::ZERO, read_pkt(&mut test_rx))
                .await
                .is_err(),
            "retransmitted after 500ms on a link with a 1s round trip"
        );

        // It must still retransmit eventually, just on the link's timescale.
        tokio::time::advance(Duration::from_secs(4)).await;
        adapter.write_buffer_flush().await.unwrap();
        let retry = read_pkt(&mut test_rx).await;
        assert_eq!(
            retry.sequence_number, sent.sequence_number,
            "should eventually retransmit the unacknowledged segment"
        );
    }

    // ------------------------------------------------------------------
    // Flow control: our advertised receive window
    // ------------------------------------------------------------------

    /// The window we advertise must describe the room that is actually left,
    /// not a constant.
    ///
    /// Every segment used to carry a hardcoded `u16::MAX - 1`, which with
    /// window scale 8 promised the peer ~16 MiB against an unbounded
    /// `read_buffer`.
    #[tokio::test]
    async fn advertised_window_tracks_buffered_data() {
        let (adapter_end, test_end) = tokio::io::duplex(1 << 18);
        let (mut test_rx, mut test_tx) = tokio::io::split(test_end);
        let mut adapter = Adapter::new(
            Box::new(TestTransport(adapter_end)),
            IpAddr::V6(HOST_IP),
            IpAddr::V6(PEER_IP),
        );
        let recv_window = 64 * 1024;
        adapter.set_recv_window(recv_window);

        let hp = handshake(&mut adapter, &mut test_rx, &mut test_tx).await;

        // Fill half the window without reading any of it.
        let half = recv_window / 2;
        let chunk = vec![1u8; half];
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
                &chunk,
            ))
            .await
            .unwrap();
        adapter.process_tcp_packet().await.unwrap();

        let ack = read_pkt(&mut test_rx).await;
        let scaled = (ack.window_size as usize) << OUR_WSCALE;
        assert!(
            scaled <= recv_window - half + (1 << OUR_WSCALE),
            "advertised {scaled} bytes with {half} of {recv_window} already buffered"
        );
        assert!(scaled > 0, "window should not be shut at half full");

        // Draining the buffer must reopen it.
        let got = adapter.recv(hp).await.unwrap();
        assert_eq!(got.len(), half);

        test_tx
            .write_all(&peer_ipv6_pkt(
                hp,
                PEER_DATA_ISN + half as u32,
                0,
                TcpFlags {
                    psh: true,
                    ack: true,
                    ..Default::default()
                },
                b"x",
            ))
            .await
            .unwrap();
        adapter.process_tcp_packet().await.unwrap();
        let ack2 = read_pkt(&mut test_rx).await;
        assert!(
            ((ack2.window_size as usize) << OUR_WSCALE) > scaled,
            "window should reopen once the reader drains the buffer"
        );
    }

    /// A peer that ignores the advertised window must not be able to make us
    /// buffer without limit; the excess is simply not acknowledged.
    #[tokio::test]
    async fn peer_cannot_overrun_the_advertised_window() {
        let (adapter_end, test_end) = tokio::io::duplex(1 << 19);
        let (mut test_rx, mut test_tx) = tokio::io::split(test_end);
        let mut adapter = Adapter::new(
            Box::new(TestTransport(adapter_end)),
            IpAddr::V6(HOST_IP),
            IpAddr::V6(PEER_IP),
        );
        let recv_window = 8 * 1024;
        adapter.set_recv_window(recv_window);

        let hp = handshake(&mut adapter, &mut test_rx, &mut test_tx).await;

        // Three times the window, in one segment.
        let flood = vec![9u8; recv_window * 3];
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
                &flood,
            ))
            .await
            .unwrap();
        adapter.process_tcp_packet().await.unwrap();

        let ack = read_pkt(&mut test_rx).await;
        // Only a window's worth may be acknowledged, so the peer knows to
        // resend the rest rather than assuming we hold it.
        let acked = ack.acknowledgment_number.wrapping_sub(PEER_DATA_ISN) as usize;
        assert_eq!(
            acked, recv_window,
            "acknowledged {acked} bytes against a {recv_window}-byte window"
        );

        let buffered = adapter.recv(hp).await.unwrap();
        assert_eq!(
            buffered.len(),
            recv_window,
            "buffered beyond the advertised window"
        );
    }

    // ------------------------------------------------------------------
    // Orderly close
    // ------------------------------------------------------------------

    /// Closing must not discard data the caller already wrote but the send
    /// window had not let out yet; the FIN goes out behind it.
    #[tokio::test]
    async fn close_sends_queued_data_before_the_fin() {
        tokio::time::pause();

        let (adapter_end, test_end) = tokio::io::duplex(1 << 18);
        let (mut test_rx, mut test_tx) = tokio::io::split(test_end);
        let mut adapter = Adapter::new(
            Box::new(TestTransport(adapter_end)),
            IpAddr::V6(HOST_IP),
            IpAddr::V6(PEER_IP),
        );

        let hp = handshake(&mut adapter, &mut test_rx, &mut test_tx).await;

        // Shut the window so the write cannot go out immediately.
        test_tx.write_all(&peer_ack_win(hp, 0, 0)).await.unwrap();
        adapter.process_tcp_packet().await.unwrap();

        adapter.queue_send(b"important", hp).unwrap();
        adapter.close(hp).await.unwrap();

        // The close is pending, not done: no FIN may precede the data.
        adapter.write_buffer_flush().await.unwrap();
        let probe = read_pkt(&mut test_rx).await;
        assert!(
            !probe.flags.fin,
            "FIN was sent while queued data was still unsent"
        );

        // Reopen the window; the data goes out, then the FIN behind it.
        test_tx
            .write_all(&peer_ack_win(hp, probe.sequence_number, 4096))
            .await
            .unwrap();
        adapter.process_tcp_packet().await.unwrap();
        adapter.write_buffer_flush().await.unwrap();

        let mut saw_data = None;
        let mut fin = None;
        for _ in 0..4 {
            let pkt = read_pkt(&mut test_rx).await;
            if pkt.payload == b"important" {
                saw_data = Some(pkt.sequence_number + pkt.payload.len() as u32);
            }
            if pkt.flags.fin {
                fin = Some(pkt.sequence_number);
                break;
            }
        }

        let data_end = saw_data.expect("queued data was dropped by close");
        let fin_seq = fin.expect("no FIN was sent after the data drained");
        assert_eq!(
            fin_seq, data_end,
            "FIN's sequence number must follow the last data byte"
        );
    }

    /// Writing to a connection that is closing is refused rather than silently
    /// queued behind a FIN that will never carry it.
    #[tokio::test]
    async fn writes_after_close_are_refused() {
        let (adapter_end, test_end) = tokio::io::duplex(1 << 18);
        let (mut test_rx, mut test_tx) = tokio::io::split(test_end);
        let mut adapter = Adapter::new(
            Box::new(TestTransport(adapter_end)),
            IpAddr::V6(HOST_IP),
            IpAddr::V6(PEER_IP),
        );

        let hp = handshake(&mut adapter, &mut test_rx, &mut test_tx).await;
        test_tx.write_all(&peer_ack_win(hp, 0, 0)).await.unwrap();
        adapter.process_tcp_packet().await.unwrap();

        adapter.queue_send(b"first", hp).unwrap();
        adapter.close(hp).await.unwrap();

        let err = adapter
            .queue_send(b"late", hp)
            .expect_err("write after close should be refused");
        assert_eq!(err.kind(), ErrorKind::BrokenPipe);
    }

    // ------------------------------------------------------------------
    // Throughput: ACK and segment batching
    // ------------------------------------------------------------------

    /// A burst of inbound segments must be answered with one cumulative ACK,
    /// not one ACK each.
    ///
    /// A transport read routinely delivers several segments at once. The old
    /// code answered each individually — an ACK packet plus a `write`/`flush`
    /// syscall pair per segment received.
    #[tokio::test]
    async fn burst_of_segments_gets_one_cumulative_ack() {
        let (adapter_end, test_end) = tokio::io::duplex(1 << 18);
        let (mut test_rx, mut test_tx) = tokio::io::split(test_end);
        let mut adapter = Adapter::new(
            Box::new(TestTransport(adapter_end)),
            IpAddr::V6(HOST_IP),
            IpAddr::V6(PEER_IP),
        );

        let hp = handshake(&mut adapter, &mut test_rx, &mut test_tx).await;

        // Ten segments written as one batch, so they arrive together.
        const N: u32 = 10;
        let chunk = vec![3u8; 256];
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

        adapter.process_tcp_packet().await.unwrap();

        // Everything should have been taken in.
        let got = adapter.uncache(usize::MAX, hp).unwrap();
        assert_eq!(
            got.len(),
            chunk.len() * N as usize,
            "the whole burst should have been drained in one pass"
        );

        // And answered exactly once, covering all of it.
        let ack = read_pkt(&mut test_rx).await;
        assert!(ack.flags.ack);
        assert_eq!(
            ack.acknowledgment_number,
            PEER_DATA_ISN + N * chunk.len() as u32,
            "the single ACK must cover the whole burst"
        );
        assert!(
            tokio::time::timeout(Duration::ZERO, read_pkt(&mut test_rx))
                .await
                .is_err(),
            "a {N}-segment burst produced more than one ACK"
        );
    }

    /// An outgoing data segment carries the acknowledgement, so no separate
    /// ACK packet is emitted for data that arrived just before it.
    #[tokio::test]
    async fn outgoing_data_piggybacks_the_ack() {
        let (adapter_end, test_end) = tokio::io::duplex(1 << 18);
        let (mut test_rx, mut test_tx) = tokio::io::split(test_end);
        let mut adapter = Adapter::new(
            Box::new(TestTransport(adapter_end)),
            IpAddr::V6(HOST_IP),
            IpAddr::V6(PEER_IP),
        );

        let hp = handshake(&mut adapter, &mut test_rx, &mut test_tx).await;

        // Inbound data, left unacknowledged for the moment.
        adapter
            .process_tcp_packet_from_payload(&tcp_seg(
                hp,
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

        // Our own reply goes out; it must carry the acknowledgement.
        adapter.queue_send(b"reply", hp).unwrap();
        adapter.write_buffer_flush().await.unwrap();

        let psh = read_pkt(&mut test_rx).await;
        assert_eq!(psh.payload, b"reply");
        assert!(psh.flags.ack, "outgoing data should carry the ACK flag");
        assert_eq!(
            psh.acknowledgment_number,
            PEER_DATA_ISN + 7,
            "piggybacked ACK must cover the received data"
        );
        assert!(
            tokio::time::timeout(Duration::ZERO, read_pkt(&mut test_rx))
                .await
                .is_err(),
            "a bare ACK was sent even though outgoing data carried it"
        );
    }

    /// A full send window is written out as one batch rather than flushing the
    /// transport once per MSS-sized segment.
    #[tokio::test]
    async fn full_window_is_written_as_one_batch() {
        let (adapter_end, test_end) = tokio::io::duplex(1 << 20);
        let (mut test_rx, mut test_tx) = tokio::io::split(test_end);
        let mut adapter = Adapter::new(
            Box::new(TestTransport(adapter_end)),
            IpAddr::V6(HOST_IP),
            IpAddr::V6(PEER_IP),
        );

        let hp = handshake(&mut adapter, &mut test_rx, &mut test_tx).await;

        // Several MSS worth of data in one go.
        let mss = DEFAULT_MSS;
        let payload = vec![5u8; mss * 6];
        adapter.queue_send(&payload, hp).unwrap();
        adapter.write_buffer_flush().await.unwrap();

        // All of it should be on the wire, in order, as full-sized segments.
        let mut seen = 0usize;
        let mut segments = 0;
        while seen < payload.len() {
            let pkt = read_pkt(&mut test_rx).await;
            assert!(!pkt.payload.is_empty(), "expected a data segment");
            assert!(
                pkt.payload.len() <= mss,
                "segment of {} exceeds the MSS of {mss}",
                pkt.payload.len()
            );
            seen += pkt.payload.len();
            segments += 1;
        }
        assert_eq!(seen, payload.len());
        assert!(
            segments >= 6,
            "expected the data split across MSS-sized segments, got {segments}"
        );
    }

    /// The SYN must advertise our MSS, and segments must respect whatever the
    /// peer advertises back.
    #[tokio::test]
    async fn syn_advertises_mss_and_peer_mss_is_honoured() {
        let (adapter_end, test_end) = tokio::io::duplex(1 << 20);
        let (mut test_rx, mut test_tx) = tokio::io::split(test_end);
        let mut adapter = Adapter::new(
            Box::new(TestTransport(adapter_end)),
            IpAddr::V6(HOST_IP),
            IpAddr::V6(PEER_IP),
        );

        let hp = adapter.begin_connect(PEER_PORT).unwrap();
        adapter.write_buffer_flush().await.unwrap();

        let syn = read_pkt(&mut test_rx).await;
        assert!(syn.flags.syn);
        assert_eq!(
            crate::packets::parse_mss(&syn.options),
            Some(DEFAULT_MSS as u16),
            "SYN must advertise our MSS, or the peer assumes the 536-byte default"
        );

        // Answer with a deliberately small MSS.
        const PEER_MSS: u16 = 400;
        let mut options = Vec::new();
        options.extend_from_slice(&crate::packets::mss_option(PEER_MSS));
        options.extend_from_slice(&crate::packets::window_scale_option(0));
        while options.len() % 4 != 0 {
            options.push(1);
        }
        test_tx
            .write_all(&ipv6_wrap_opts(
                hp,
                PEER_ISN,
                syn.sequence_number.wrapping_add(1),
                TcpFlags {
                    syn: true,
                    ack: true,
                    ..Default::default()
                },
                &options,
            ))
            .await
            .unwrap();
        adapter.process_tcp_packet().await.unwrap();
        let _ack = read_pkt(&mut test_rx).await;

        // Our segments must now respect the peer's smaller limit, not the
        // adapter-wide MSS.
        adapter.queue_send(&vec![1u8; 2000], hp).unwrap();
        adapter.write_buffer_flush().await.unwrap();

        let first = read_pkt(&mut test_rx).await;
        assert_eq!(
            first.payload.len(),
            PEER_MSS as usize,
            "segment must be capped at the MSS the peer advertised"
        );
    }
}
