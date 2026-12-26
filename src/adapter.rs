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

/// Maximum time a closing connection may wait for its send buffer / unacked
/// segments to drain (including when the peer's receive window is stuck at 0)
/// before its state is forcibly reaped so the entry cannot leak indefinitely.
const DEFAULT_CLOSE_TIMEOUT: std::time::Duration = RETRANSMIT_BUDGET;

/// Maximum time a single underlying transport write / flush / shutdown step in
/// [`Adapter::flush_outbox`] (or [`Adapter::shutdown`]) may block making zero
/// progress before failing with `ErrorKind::TimedOut`. Prevents a silently
/// dropped tunnel peer from wedging the driver loop indefinitely.
const DEFAULT_WRITE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// Maximum number of unread UDP datagrams buffered per bound local port before
/// oldest datagrams are dropped to keep memory bounded (favoring fresh packets
/// for real-time RTP/display streams).
pub(crate) const MAX_UDP_QUEUE: usize = 256;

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

    /// Back-off before the next SYN retransmission: 250ms, 500ms, 1s, …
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

    // --- Fast retransmit / NewReno recovery (RFC 5681 / RFC 6582) ---
    /// Highest cumulative ACK seen, to recognise duplicates.
    last_ack_seen: u32,
    /// Consecutive duplicate ACKs for `last_ack_seen`.
    dup_acks: u32,
    /// When in NewReno fast recovery, the next-to-send sequence number recorded
    /// when recovery started (equivalent to RFC 6582 §3.2 `recover` + 1).
    /// Partial ACKs below this point immediately retransmit the next unacked
    /// segment and restart its RTO; an ACK reaching or passing it exits
    /// recovery. Because this stack has no dynamic `cwnd`/`ssthresh` (pacing
    /// uses fixed `send_window` + peer's advertised window), RFC 6582 §3.2's
    /// congestion-window deflation/inflation steps intentionally do not apply.
    fast_recovery_end: Option<u32>,

    // --- Persist timer (zero-window probing) ---
    /// When the last zero-window probe went out, if the peer's window is shut.
    zwp_sent_at: Option<Instant>,
    /// Probes sent in the current persist episode, which sets the back-off.
    /// Counted rather than stored as an interval so the gap always derives from
    /// the connection's *current* RTO.
    zwp_probes: u32,

    /// A close was requested. Remaining `write_buffer` bytes still go out and
    /// all `unacked` segments are waited on before the FIN follows; no new
    /// writes are accepted.
    closing: bool,

    /// Local write-half shutdown was requested (`StreamHandle::poll_shutdown`).
    /// Remaining `write_buffer` bytes and `unacked` segments still drain before
    /// the FIN is sent, after which the connection transitions to `FinWait1` /
    /// `FinWait2` while keeping the read half open.
    shutdown_write: bool,

    /// Retransmission tracking for the FIN sent on entering `FinWait1`.
    fin_sent_at: Option<Instant>,
    fin_first_sent_at: Option<Instant>,
    fin_retries: u32,

    /// When `closing` was first entered, so a connection stuck behind a closed
    /// peer window (`peer_window == 0`) cannot linger forever.
    closing_since: Option<Instant>,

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
    /// Local FIN has been transmitted (consuming 1 sequence number) and we are
    /// awaiting the peer's ACK of that FIN. Inbound data and peer FIN are still
    /// accepted.
    FinWait1,
    /// Peer acknowledged our FIN; write half is closed while the read half
    /// remains open until the peer sends its FIN or the stream is closed.
    FinWait2,
    Error(ErrorKind),
}

impl ConnectionStatus {
    /// True while the connection may still receive peer data, ACKs, and FINs.
    fn is_open_for_recv(&self) -> bool {
        matches!(self, Self::Connected | Self::FinWait1 | Self::FinWait2)
    }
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
            fast_recovery_end: None,
            zwp_sent_at: None,
            zwp_probes: 0,
            closing: false,
            shutdown_write: false,
            fin_sent_at: None,
            fin_first_sent_at: None,
            fin_retries: 0,
            closing_since: None,
            window_closed: false,
            peer_mss: None,
            pending_ack: false,
        }
    }

    /// Drop all outbound queues and timer state once the connection has failed
    /// (RST or retransmit timeout) so nothing further is sent or kept alive.
    ///
    /// Deliberately preserves `closing` / `closing_since` so a connection that
    /// was already closing when it failed is still recognized as closing and
    /// immediately reaped instead of leaking its port/state forever.
    fn clear_buffers_on_error(&mut self) {
        self.unacked.clear();
        self.bytes_in_flight = 0;
        self.write_buffer.clear();
        self.pending_ack = false;
        self.fast_recovery_end = None;
        self.fin_sent_at = None;
        self.fin_first_sent_at = None;
        self.clear_persist();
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
/// sliding-window flow control with RFC 6298 adaptive RTO, fast retransmit, and
/// zero-window persist probing.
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
    /// How long a closing connection may wait for its send buffer / unacked
    /// segments to drain before being forcibly reaped.
    close_timeout: std::time::Duration,
    /// Maximum time a single transport write / flush / shutdown step may stall
    /// making zero progress before failing with `TimedOut`.
    write_timeout: std::time::Duration,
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
    /// Serialized IP packets waiting to be written to `peer`, concatenated into
    /// a single flat buffer so one `peer.write` puts the whole batch on the wire
    /// (one syscall / one TLS record instead of one per MSS segment).
    ///
    /// Cancel safe: `outbox_offset` advances only for bytes `peer.write`
    /// actually accepted, so a cancelled flush resumes at the exact byte boundary
    /// without desyncing framing.
    outbox: Vec<u8>,
    /// How many leading bytes of `outbox` have already been written to `peer`.
    outbox_offset: usize,
    /// Last `host_port` served during round-robin [`Self::write_buffer_flush`]
    /// so no single bulk stream can starve sibling streams on the same tunnel.
    flush_cursor: u16,
}

impl Adapter {
    /// Construct a new [`Adapter`], returning `ErrorKind::InvalidInput` if
    /// `host_ip` and `peer_ip` do not belong to the same IP address family
    /// (both IPv4 or both IPv6).
    pub fn try_new(
        peer: Box<dyn ReadWrite>,
        host_ip: IpAddr,
        peer_ip: IpAddr,
    ) -> Result<Self, std::io::Error> {
        if host_ip.is_ipv4() != peer_ip.is_ipv4() {
            return Err(std::io::Error::new(
                ErrorKind::InvalidInput,
                "host_ip and peer_ip must be the same IP version",
            ));
        }
        Ok(Self::new(peer, host_ip, peer_ip))
    }

    pub fn new(peer: Box<dyn ReadWrite>, host_ip: IpAddr, peer_ip: IpAddr) -> Self {
        Self {
            peer,
            host_ip,
            peer_ip,
            states: HashMap::new(),
            pending_connects: HashMap::new(),
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            close_timeout: DEFAULT_CLOSE_TIMEOUT,
            write_timeout: DEFAULT_WRITE_TIMEOUT,
            dropped: Vec::new(),
            read_buf: vec![0u8; MAX_IP_PACKET],
            head: 0,
            tail: 0,
            pcap: None,
            mss: DEFAULT_MSS,
            send_window: DEFAULT_SEND_WINDOW,
            recv_window: DEFAULT_RECV_WINDOW,
            udp_sockets: HashMap::new(),
            outbox: Vec::new(),
            outbox_offset: 0,
            flush_cursor: 0,
        }
    }

    fn validate_ip_family(&self) -> Result<(), std::io::Error> {
        if self.host_ip.is_ipv4() != self.peer_ip.is_ipv4() {
            return Err(std::io::Error::new(
                ErrorKind::InvalidInput,
                "host_ip and peer_ip must be the same IP version",
            ));
        }
        Ok(())
    }

    /// Maximum TCP data payload encodable in a single packet for this adapter's
    /// IP address family (`65535 - 20 (IPv4) - 20 (TCP) = 65495` for IPv4;
    /// `65535 - 20 (TCP) = 65515` for IPv6).
    fn max_tcp_payload(&self) -> usize {
        if self.host_ip.is_ipv4() {
            (u16::MAX as usize) - 20 - 20
        } else {
            (u16::MAX as usize) - 20
        }
    }

    /// Set the Maximum Segment Size (MSS) for outbound TCP segments.
    ///
    /// This should be `MTU - 40 (IPv6 header) - 20 (TCP header)` for the
    /// tunnel you are using. Defaults to 1220 (based on IPv6 min MTU 1280).
    /// Clamped to `[1, max_tcp_payload]` for the adapter's IP address family so
    /// segmentation can never stall or exceed the 16-bit IP/TCP length limit.
    pub fn set_mss(&mut self, mss: usize) -> &mut Self {
        self.mss = mss.clamp(1, self.max_tcp_payload());
        self
    }

    pub fn set_send_window(&mut self, window: usize) -> &mut Self {
        self.send_window = window;
        self
    }

    pub(crate) fn send_window(&self) -> usize {
        self.send_window
    }

    pub(crate) fn close_timeout(&self) -> std::time::Duration {
        self.close_timeout
    }

    #[cfg(test)]
    pub(crate) fn set_close_timeout(&mut self, timeout: std::time::Duration) -> &mut Self {
        self.close_timeout = timeout;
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

    /// Maximum time a single underlying transport write, flush, or shutdown
    /// call may stall without making progress before failing with `TimedOut`.
    /// Defaults to 10s.
    pub fn set_write_timeout(&mut self, timeout: std::time::Duration) -> &mut Self {
        self.write_timeout = timeout;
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

    /// The receive window to advertise for `state`, honouring RFC 7323 §2.2:
    /// window scaling applies in *both* directions only when the peer also
    /// sent a Window Scale option in its SYN-ACK (`peer_wscale.is_some()`).
    /// When the peer did not negotiate window scaling, the raw 16-bit window
    /// field is unscaled (`free.min(u16::MAX)`).
    fn advertised_window(&self, state: &ConnectionState) -> u16 {
        let free = self.recv_window.saturating_sub(state.read_buffer.len());
        let shift = if state.peer_wscale.is_some() {
            OUR_WSCALE
        } else {
            0
        };
        (free >> shift).min(u16::MAX as usize) as u16
    }

    /// Minimum free receive-buffer space required before proactively reopening
    /// a previously closed window (Clark's SWS avoidance, RFC 9293 §3.8.6.2.2),
    /// ensuring the scaled wire window is non-zero and at least `min(MSS, RCV/2)`.
    fn sws_reopen_threshold(&self, state: &ConnectionState) -> usize {
        let quantum = if state.peer_wscale.is_some() {
            1usize << OUR_WSCALE
        } else {
            1
        };
        self.mss.min(self.recv_window / 2).max(quantum)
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
        self.validate_ip_family()?;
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
    /// are removed from the pending set. Synchronous on purpose so callers can
    /// drive it without introducing an await cancellation point.
    pub(crate) fn poll_connects(&mut self) -> Vec<ConnectOutcome> {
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
                ConnectionStatus::Connected
                | ConnectionStatus::FinWait1
                | ConnectionStatus::FinWait2 => {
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

    /// The soonest instant any timer in the adapter needs attention:
    /// - in-flight SYN retransmissions / connect timeouts,
    /// - unacked segment RTO / retransmit budget deadlines,
    /// - zero-window persist probes,
    /// - closing drain timeouts.
    ///
    /// Drives the event loop with an absolute deadline instead of a relative
    /// polling sleep, so high-frequency traffic on one stream can never starve
    /// another stream's retransmission or persist timer.
    pub(crate) fn next_deadline(&self) -> Option<Instant> {
        let mut earliest: Option<Instant> = self
            .pending_connects
            .values()
            .map(|p| p.deadline(self.connect_timeout))
            .min();

        let mut consider = |t: Instant| {
            earliest = Some(match earliest {
                Some(cur) => cur.min(t),
                None => t,
            });
        };

        for state in self.states.values() {
            match state.status {
                ConnectionStatus::Connected => {
                    if let Some(seg) = state.unacked.front() {
                        let rto_at = seg.sent_at + state.rto;
                        let budget_at = seg.first_sent_at + RETRANSMIT_BUDGET;
                        consider(rto_at.min(budget_at));
                    } else if state.peer_window == 0 && !state.write_buffer.is_empty() {
                        // Zero-window persist timer: once armed, fire at `at + zwp_interval()`;
                        // if not armed yet, wake immediately so `check_persist` arms it.
                        let due = match state.zwp_sent_at {
                            Some(at) => at + state.zwp_interval(),
                            None => Instant::now(),
                        };
                        consider(due);
                    }
                    if state.closing
                        && let Some(since) = state.closing_since
                    {
                        consider(since + self.close_timeout);
                    }
                }
                ConnectionStatus::FinWait1 => {
                    if let (Some(sent_at), Some(first_sent_at)) =
                        (state.fin_sent_at, state.fin_first_sent_at)
                    {
                        let rto_at = sent_at + state.rto;
                        let budget_at = first_sent_at + RETRANSMIT_BUDGET;
                        consider(rto_at.min(budget_at));
                    }
                    if state.closing
                        && let Some(since) = state.closing_since
                    {
                        consider(since + self.close_timeout);
                    }
                }
                ConnectionStatus::FinWait2 => {
                    if state.closing
                        && let Some(since) = state.closing_since
                    {
                        consider(since + self.close_timeout);
                    }
                }
                ConnectionStatus::WaitingForSyn | ConnectionStatus::Error(_) => {}
            }
        }

        earliest
    }

    /// Blocking connect, for the single-task [`crate::stream::AdapterStream`]
    /// path where the caller owns the adapter outright and has no other
    /// streams to starve.
    ///
    /// Built on [`Adapter::begin_connect`] / [`Adapter::poll_connects`] so both
    /// entry points share one handshake implementation and one timeout.
    pub(crate) async fn connect(&mut self, port: u16) -> Result<u16, std::io::Error> {
        let host_port = self.begin_connect(port)?;
        let res = loop {
            // Report the SYN (and any retransmission) before waiting on the peer.
            for outcome in self.poll_connects() {
                if outcome.host_port == host_port {
                    return outcome.result.map(|()| host_port);
                }
            }

            let deadline = self.next_deadline();
            let wait = deadline
                .map(|d| d.saturating_duration_since(Instant::now()))
                .unwrap_or(INITIAL_SYN_RTO);

            tokio::select! {
                r = self.process_tcp_packet() => {
                    if let Err(e) = r {
                        break Err(e);
                    }
                }
                _ = crate::time::sleep(wait) => {}
            }
        };
        if res.is_err() {
            self.pending_connects.remove(&host_port);
            self.states.remove(&host_port);
        }
        res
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

    /// Queue window-update ACKs for any peer we previously stalled on a zero
    /// window once enough buffer space has opened up (Clark's SWS hysteresis).
    ///
    /// Called from [`Self::write_buffer_flush`] after `queue_psh` (so outgoing
    /// data piggybacks the reopened window instead of emitting a bare ACK first)
    /// and before `owing` ACKs (so only one ACK is emitted).
    fn queue_window_updates(&mut self) -> Result<(), std::io::Error> {
        let reopened: Vec<u16> = self
            .states
            .iter()
            .filter(|(_, s)| {
                if !s.window_closed || !s.status.is_open_for_recv() {
                    return false;
                }
                let free = self.recv_window.saturating_sub(s.read_buffer.len());
                free >= self.sws_reopen_threshold(s) && self.advertised_window(s) > 0
            })
            .map(|(hp, _)| *hp)
            .collect();

        for hp in reopened {
            debug!("window update on hp={hp}");
            // `queue_ack` recomputes the window and clears `window_closed`.
            self.queue_ack(hp)?;
        }
        Ok(())
    }

    /// Tell any peer we had stalled that there is room again, flushing
    /// immediately. Used on the single-task [`Adapter::recv`] path.
    pub(crate) async fn send_window_updates(&mut self) -> Result<(), std::io::Error> {
        self.queue_window_updates()?;
        self.flush_outbox().await
    }

    /// Shut the whole adapter down in an orderly way: FIN every live
    /// connected stream, push everything still queued onto the transport, then
    /// close the transport's write side.
    ///
    /// Without this, tearing down the handle dropped the adapter with packets
    /// still sitting in `outbox` — including the FINs — so the peer was left
    /// holding connections open with no indication they had ended.
    pub(crate) async fn shutdown(&mut self) -> Result<(), std::io::Error> {
        self.pending_connects.clear();
        let live: Vec<u16> = self.states.keys().copied().collect();
        for hp in live {
            // `queue_fin` sends a FIN only for `Connected` streams and simply
            // drops `WaitingForSyn` / `Error` entries without a bogus FIN.
            let _ = self.queue_fin(hp);
        }
        self.flush_outbox().await?;
        crate::time::timeout(self.write_timeout, self.peer.shutdown())
            .await
            .map_err(|_| std::io::Error::new(ErrorKind::TimedOut, "transport shutdown timed out"))?
    }

    /// Synchronous half of orderly shutdown for `host_port`: marks the
    /// connection `closing`, or queues the FIN immediately if nothing is left
    /// in `write_buffer` or `unacked`.
    ///
    /// - `WaitingForSyn` / `Error`: removed immediately without emitting a FIN.
    /// - `FinWait2` with `peer_fin`: both sides have finished their FINs and
    ///   our FIN was already ACKed, so flush any owed peer-FIN ACK and remove
    ///   immediately without emitting a duplicate FIN.
    /// - `FinWait1` (our FIN still unacknowledged) or `FinWait2` with
    ///   `!peer_fin` (peer FIN not yet received): keep the state alive under
    ///   `closing = true` + `close_timeout` so `FinWait1` keeps retransmitting
    ///   our FIN until ACKed and a late peer FIN is still properly ACKed.
    pub(crate) fn begin_close(&mut self, host_port: u16) -> Result<(), std::io::Error> {
        // A connect that is still handshaking has no owner once it is closed.
        self.pending_connects.remove(&host_port);

        let Some(state) = self.states.get_mut(&host_port) else {
            return Err(std::io::Error::new(
                ErrorKind::NotConnected,
                "not connected",
            ));
        };

        match state.status {
            ConnectionStatus::WaitingForSyn | ConnectionStatus::Error(_) => {
                // Never emit a FIN on a stream that never completed handshake or
                // already failed/reset.
                self.states.remove(&host_port);
                return Ok(());
            }
            ConnectionStatus::FinWait2 if state.peer_fin => {
                let owe_ack = state.pending_ack;
                if owe_ack {
                    self.queue_ack(host_port)?;
                }
                self.states.remove(&host_port);
                return Ok(());
            }
            ConnectionStatus::FinWait1 | ConnectionStatus::FinWait2 => {
                state.closing = true;
                if state.closing_since.is_none() {
                    state.closing_since = Some(Instant::now());
                }
                state.read_buffer.clear();
                return Ok(());
            }
            ConnectionStatus::Connected => {}
        }

        state.closing = true;
        if state.closing_since.is_none() {
            state.closing_since = Some(Instant::now());
        }
        state.read_buffer.clear();

        if state.write_buffer.is_empty() && state.unacked.is_empty() {
            if state.shutdown_write {
                self.queue_half_close_fin(host_port)
            } else {
                self.queue_fin(host_port)
            }
        } else {
            // Deferred: `write_buffer_flush` sends the FIN once both
            // `write_buffer` AND `unacked` are empty (entering `FinWait1` if
            // `shutdown_write` was requested, or reaping once `close_timeout`
            // elapses).
            Ok(())
        }
    }

    /// Initiate a TCP write-half close (`shutdown(SHUT_WR)`) for `host_port`
    /// while keeping the read half open.
    ///
    /// If `write_buffer` and `unacked` are already empty, queues the FIN
    /// immediately and transitions to [`ConnectionStatus::FinWait1`]; otherwise
    /// marks `shutdown_write` so [`Self::write_buffer_flush`] emits the FIN
    /// once all prior writes have been acknowledged. Idempotent once already
    /// in `FinWait1`/`FinWait2`.
    pub(crate) fn begin_shutdown_write(&mut self, host_port: u16) -> Result<(), std::io::Error> {
        let Some(state) = self.states.get_mut(&host_port) else {
            return Err(std::io::Error::new(
                ErrorKind::NotConnected,
                "not connected",
            ));
        };

        match state.status {
            ConnectionStatus::Error(kind) => {
                return Err(std::io::Error::new(kind, "socket error"));
            }
            ConnectionStatus::FinWait1 | ConnectionStatus::FinWait2 => return Ok(()),
            ConnectionStatus::WaitingForSyn => {
                return Err(std::io::Error::new(
                    ErrorKind::NotConnected,
                    "not connected",
                ));
            }
            ConnectionStatus::Connected => {}
        }

        if state.closing {
            return Ok(());
        }

        state.shutdown_write = true;
        if state.write_buffer.is_empty() && state.unacked.is_empty() {
            self.queue_half_close_fin(host_port)
        } else {
            Ok(())
        }
    }

    /// Queue a FIN for a write-half shutdown without removing connection state:
    /// advances `seq` by 1 (the FIN consumes a sequence number) and transitions
    /// the connection to [`ConnectionStatus::FinWait1`].
    fn queue_half_close_fin(&mut self, host_port: u16) -> Result<(), std::io::Error> {
        let (ip, window) = {
            let Some(state) = self.states.get(&host_port) else {
                return Ok(());
            };
            if state.status != ConnectionStatus::Connected {
                return Ok(());
            }
            let window = self.advertised_window(state);
            let tcp = TcpPacket::try_create(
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
            )?;
            (self.ip_wrap(&tcp)?, window)
        };
        if let Some(state) = self.states.get_mut(&host_port) {
            let now = Instant::now();
            state.seq = state.seq.wrapping_add(1);
            state.status = ConnectionStatus::FinWait1;
            state.fin_sent_at = Some(now);
            state.fin_first_sent_at = Some(now);
            state.fin_retries = 0;
            state.window_closed = window == 0;
            state.pending_ack = false;
        }
        self.log_packet(&ip)?;
        self.queue_packet(&ip);
        Ok(())
    }

    /// Begin an orderly shutdown of `host_port` and flush any queued FIN
    /// immediately.
    pub(crate) async fn close(&mut self, host_port: u16) -> Result<(), std::io::Error> {
        self.begin_close(host_port)?;
        self.flush_outbox().await
    }

    /// Forcibly remove connection state without sending a FIN (used when a
    /// deferred close times out in the handle driver).
    pub(crate) fn drop_state(&mut self, host_port: u16) {
        self.pending_connects.remove(&host_port);
        self.states.remove(&host_port);
    }

    /// Queue the FIN for a `Connected` stream and drop its state. Only called
    /// once `write_buffer` and `unacked` are empty (or during whole-adapter
    /// `shutdown`), so the FIN's sequence number follows the last data byte.
    fn queue_fin(&mut self, host_port: u16) -> Result<(), std::io::Error> {
        let Some(state) = self.states.remove(&host_port) else {
            return Ok(());
        };
        if state.status != ConnectionStatus::Connected {
            return Ok(());
        }
        let window = self.advertised_window(&state);
        let tcp = TcpPacket::try_create(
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
        )?;
        let ip = self.ip_wrap(&tcp)?;
        self.log_packet(&ip)?;
        self.queue_packet(&ip);
        Ok(())
    }

    pub(crate) fn connection_drop(&mut self, host_port: u16) {
        self.dropped.push(host_port);
    }

    /// Check whether `host_port` can accept another write into `write_buffer`
    /// without exceeding the send-window backpressure cap.
    ///
    /// Returns:
    /// - `Ok(true)` if `write_buffer` is currently empty or below `send_window`
    ///   (an empty buffer always accepts at least one chunk so an oversized
    ///   write can never deadlock),
    /// - `Ok(false)` if `write_buffer` is full and the caller should wait,
    /// - `Err(_)` if the connection is errored, closing, or absent.
    pub(crate) fn write_buffer_can_accept(&self, host_port: u16) -> Result<bool, std::io::Error> {
        match self.states.get(&host_port) {
            Some(s) if matches!(s.status, ConnectionStatus::Error(_)) => {
                let ConnectionStatus::Error(kind) = s.status else {
                    unreachable!()
                };
                Err(std::io::Error::new(kind, "socket error"))
            }
            Some(s) if s.closing || s.shutdown_write => Err(std::io::Error::new(
                ErrorKind::BrokenPipe,
                "connection is closing",
            )),
            Some(s) if s.status != ConnectionStatus::Connected => Err(std::io::Error::new(
                ErrorKind::NotConnected,
                "not connected",
            )),
            Some(s) => Ok(s.write_buffer.is_empty() || s.write_buffer.len() < self.send_window),
            None => Err(std::io::Error::new(
                ErrorKind::NotConnected,
                "not connected",
            )),
        }
    }

    pub(crate) fn queue_send(
        &mut self,
        payload: &[u8],
        host_port: u16,
    ) -> Result<(), std::io::Error> {
        match self.states.get_mut(&host_port) {
            Some(s) if matches!(s.status, ConnectionStatus::Error(_)) => {
                let ConnectionStatus::Error(kind) = s.status else {
                    unreachable!()
                };
                Err(std::io::Error::new(kind, "socket error"))
            }
            Some(s) if s.closing || s.shutdown_write => Err(std::io::Error::new(
                ErrorKind::BrokenPipe,
                "connection is closing",
            )),
            Some(s) if s.status != ConnectionStatus::Connected => Err(std::io::Error::new(
                ErrorKind::NotConnected,
                "not connected",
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
                    let data = std::mem::take(&mut state.read_buffer);
                    let _ = state;
                    // On the single-task `AdapterStream` path there is no
                    // background handle loop to reopen a zero window after the
                    // reader drains `read_buffer`, so do it right here.
                    self.send_window_updates().await?;
                    return Ok(data);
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
    async fn send_packet(&mut self, ip: &[u8]) -> Result<(), std::io::Error> {
        self.queue_packet(ip);
        self.flush_outbox().await
    }

    /// Append an IP packet to the flat outbox without touching the transport.
    ///
    /// Senders on a hot path use this so one `flush_outbox` writes the entire
    /// batch in a single `peer.write` call (one syscall / one TLS record
    /// instead of one per MSS-sized segment or ACK).
    fn queue_packet(&mut self, ip: &[u8]) {
        self.outbox.extend_from_slice(ip);
    }

    /// Write all queued packets to the transport in one contiguous buffer.
    /// Cancel safe: `outbox_offset` advances only for bytes `peer.write`
    /// actually accepted, so a cancelled flush resumes at the exact byte.
    /// Each write/flush step is bounded by `write_timeout` so a stalled
    /// transport making zero progress fails with `TimedOut` instead of wedging
    /// the driver loop indefinitely.
    async fn flush_outbox(&mut self) -> Result<(), std::io::Error> {
        if self.outbox_offset >= self.outbox.len() {
            self.outbox.clear();
            self.outbox_offset = 0;
            return Ok(());
        }
        while self.outbox_offset < self.outbox.len() {
            let n = crate::time::timeout(
                self.write_timeout,
                self.peer.write(&self.outbox[self.outbox_offset..]),
            )
            .await
            .map_err(|_| std::io::Error::new(ErrorKind::TimedOut, "transport write timed out"))??;
            if n == 0 {
                return Err(std::io::Error::new(
                    ErrorKind::WriteZero,
                    "transport accepted no bytes",
                ));
            }
            self.outbox_offset += n;
        }
        self.outbox.clear();
        self.outbox_offset = 0;
        crate::time::timeout(self.write_timeout, self.peer.flush())
            .await
            .map_err(|_| std::io::Error::new(ErrorKind::TimedOut, "transport flush timed out"))?
    }

    // -----------------------------------------------------------------------
    // Flush / retransmit
    // -----------------------------------------------------------------------

    /// Returns true if any connection has unacked segments in flight, pending write-buffer bytes,
    /// or connections waiting for SYN-ACK.
    #[inline]
    #[allow(dead_code)]
    pub(crate) fn has_pending_work(&self) -> bool {
        !self.dropped.is_empty()
            || self.outbox_offset < self.outbox.len()
            || !self.pending_connects.is_empty()
            || self.states.values().any(|s| {
                !s.unacked.is_empty()
                    || !s.write_buffer.is_empty()
                    || matches!(
                        s.status,
                        ConnectionStatus::WaitingForSyn | ConnectionStatus::FinWait1
                    )
                    || s.closing
                    || s.shutdown_write
                    || s.pending_ack
            })
    }

    /// Drain pending write-buffer data into outbound segments, up to the
    /// effective send window (`min(send_window, peer_window)`), interleaved
    /// round-robin across active connections starting after `flush_cursor` so
    /// no bulk stream starves sibling streams, then check for timed-out
    /// retransmissions, persist probes, closing states, and owed ACKs — writing
    /// the entire batch in one transport flush.
    pub(crate) async fn write_buffer_flush(&mut self) -> Result<(), std::io::Error> {
        // Finish writing anything a cancelled flush left behind first.
        self.flush_outbox().await?;
        // Check retransmissions first so a timed-out connection is marked before
        // we attempt to send new data on it.
        self.check_retransmissions()?;
        // Drop closing connections that failed or hit the close drain timeout
        // (e.g. peer stuck on zero window forever).
        self.check_closing_timeouts();

        let mut host_ports: Vec<u16> = self
            .states
            .iter()
            .filter(|(_, s)| s.status == ConnectionStatus::Connected)
            .map(|(&hp, _)| hp)
            .collect();
        host_ports.sort_unstable();
        if !host_ports.is_empty() {
            let start = host_ports.partition_point(|&hp| hp <= self.flush_cursor);
            host_ports.rotate_left(start);
        }

        // Round-robin: emit at most one MSS-sized segment per connection per
        // pass so interactive streams interleave fairly with bulk transfers
        // inside the single coalesced outbox flush.
        let mut last_served: Option<u16> = None;
        loop {
            let mut progressed = false;
            for &hp in &host_ports {
                let chunk: Option<Arc<[u8]>> = {
                    let Some(state) = self.states.get(&hp) else {
                        continue;
                    };
                    if state.status != ConnectionStatus::Connected || state.write_buffer.is_empty()
                    {
                        continue;
                    }
                    let cap = self.send_window.min(state.peer_window as usize);
                    if state.bytes_in_flight >= cap {
                        continue;
                    }
                    let remaining = cap - state.bytes_in_flight;
                    // Never send a segment larger than the peer said it can
                    // take (ignoring bogus MSS=0), nor larger than our own
                    // transport or IP address family allows.
                    let mss = match state.peer_mss {
                        Some(peer) if peer > 0 => self.mss.min(peer as usize),
                        _ => self.mss,
                    }
                    .clamp(1, self.max_tcp_payload());
                    let n = state.write_buffer.len().min(mss).min(remaining);
                    if n == 0 {
                        continue;
                    }
                    let v: Vec<u8> = state.write_buffer.iter().take(n).copied().collect();
                    Some(Arc::from(v))
                };
                let Some(chunk) = chunk else {
                    continue;
                };
                let chunk_len = chunk.len();
                if self.queue_psh(chunk, hp).is_ok() {
                    if let Some(state) = self.states.get_mut(&hp) {
                        state.write_buffer.drain(..chunk_len);
                    }
                    last_served = Some(hp);
                    progressed = true;
                }
            }
            if !progressed {
                break;
            }
        }
        if let Some(hp) = last_served {
            self.flush_cursor = hp;
        }

        for &hp in &host_ports {
            // The window may be shut rather than merely full. Probe it once
            // `unacked` is empty, or nothing will ever reopen it.
            self.check_persist(hp)?;
        }

        // Reap connections that were dropped while we had the lock.
        let dropped: Vec<u16> = std::mem::take(&mut self.dropped);
        for hp in dropped {
            if self.states.contains_key(&hp) {
                let _ = self.begin_close(hp);
            }
        }

        // Connections whose close was waiting on the send buffer and in-flight
        // segments can now finish: the FIN follows the last acknowledged byte,
        // queued synchronously so it shares the single flush below. Streams
        // that requested a write-half close (`shutdown_write`) transition via
        // `half_closing` below so they enter `FinWait1` and retain FIN
        // retransmission and peer-FIN ACK handling.
        let finishing: Vec<u16> = self
            .states
            .iter()
            .filter(|(_, s)| {
                s.closing
                    && !s.shutdown_write
                    && s.status == ConnectionStatus::Connected
                    && s.write_buffer.is_empty()
                    && s.unacked.is_empty()
            })
            .map(|(hp, _)| *hp)
            .collect();
        for hp in finishing {
            self.queue_fin(hp)?;
        }

        // Half-closed (`poll_shutdown`) streams whose pending writes and
        // unacked segments have finished draining now transmit their FIN and
        // enter `FinWait1` (preserving `closing` / `closing_since` if
        // `begin_close` has also already been called).
        let half_closing: Vec<u16> = self
            .states
            .iter()
            .filter(|(_, s)| {
                s.shutdown_write
                    && s.status == ConnectionStatus::Connected
                    && s.write_buffer.is_empty()
                    && s.unacked.is_empty()
            })
            .map(|(hp, _)| *hp)
            .collect();
        for hp in half_closing {
            self.queue_half_close_fin(hp)?;
        }

        // Reopen any stalled zero receive window once enough buffer space has
        // freed up. Running this after `queue_psh` lets outgoing data piggyback
        // the reopened window (clearing `window_closed`), and running it before
        // `owing` prevents emitting two bare ACKs.
        self.queue_window_updates()?;

        // Any acknowledgement that no outgoing segment happened to carry
        // (only for live recv-open streams; errored/reset streams never ACK).
        let owing: Vec<u16> = self
            .states
            .iter()
            .filter(|(_, s)| s.pending_ack && s.status.is_open_for_recv())
            .map(|(hp, _)| *hp)
            .collect();
        for hp in owing {
            self.queue_ack(hp)?;
        }

        // Reap closing half-closed streams whose FIN was ACKed and whose peer
        // FIN has also been received and ACKed above.
        self.reap_completed_closing();

        // One flush for everything queued above: the whole window's worth of
        // segments, retransmissions, probes, FINs, window updates, and ACKs.
        self.flush_outbox().await
    }

    /// Remove closing streams that have completed both halves of the FIN
    /// handshake (`FinWait2` + `peer_fin`) and have no pending ACK left to emit.
    fn reap_completed_closing(&mut self) {
        self.states.retain(|_, s| {
            !(s.closing && s.status == ConnectionStatus::FinWait2 && s.peer_fin && !s.pending_ack)
        });
    }

    /// Reap closing connections that have errored out or waited past
    /// `close_timeout` (for example, a peer whose receive window stayed at 0
    /// indefinitely while we tried to drain `write_buffer`).
    fn check_closing_timeouts(&mut self) {
        let expired: Vec<u16> = self
            .states
            .iter()
            .filter(|(_, s)| {
                s.closing
                    && (matches!(s.status, ConnectionStatus::Error(_))
                        || s.closing_since
                            .is_some_and(|since| since.elapsed() >= self.close_timeout))
            })
            .map(|(hp, _)| *hp)
            .collect();
        for hp in expired {
            warn!("hp={hp} closing connection timed out or errored; dropping state");
            self.states.remove(&hp);
        }
    }

    /// Probe a peer whose receive window has closed (the TCP persist timer).
    ///
    /// Without this the connection deadlocks permanently: the flush loop caps
    /// sending at `min(send_window, peer_window)`, so a `peer_window` of 0
    /// makes the cap 0 and nothing is ever sent again. `peer_window` is only
    /// refreshed by an inbound segment, and the peer — correctly — sends
    /// nothing while it waits for us to probe. Both sides then wait forever.
    ///
    /// Only probes when `unacked` is empty (while segments remain unacked, the
    /// normal RTO timer is already probing) and waits one `rto` after the
    /// window closes before firing the first probe rather than racing a
    /// window update already in flight.
    ///
    /// The probe is one byte of the next unsent data, deliberately *not*
    /// recorded in `unacked` and without advancing `seq`. If the peer accepts
    /// it and replies with `ack == seq + 1`, ACK processing advances `seq` and
    /// pops that byte from `write_buffer`. Keeping the probe out of `unacked`
    /// keeps it out of [`RETRANSMIT_BUDGET`], matching TCP's rule that a
    /// connection in persist state does not time out.
    fn check_persist(&mut self, host_port: u16) -> Result<(), std::io::Error> {
        let probe = {
            let Some(state) = self.states.get_mut(&host_port) else {
                return Ok(());
            };
            if state.status != ConnectionStatus::Connected {
                return Ok(());
            }
            if state.peer_window != 0 || state.write_buffer.is_empty() {
                state.clear_persist();
                return Ok(());
            }
            // Wait until all in-flight segments are acknowledged before
            // entering persist probing.
            if !state.unacked.is_empty() {
                return Ok(());
            }
            match state.zwp_sent_at {
                None => {
                    // Window just closed with queued data: arm the persist
                    // timer and wait one RTO before sending the first probe.
                    state.zwp_sent_at = Some(Instant::now());
                    return Ok(());
                }
                Some(at) if at.elapsed() < state.zwp_interval() => return Ok(()),
                Some(_) => state.write_buffer.front().copied(),
            }
        };

        let Some(byte) = probe else {
            return Ok(());
        };

        let ip = {
            let Some(state) = self.states.get(&host_port) else {
                return Ok(());
            };
            let window = self.advertised_window(state);
            let tcp = TcpPacket::try_create(
                self.host_ip,
                self.peer_ip,
                state.host_port,
                state.peer_port,
                state.seq,
                state.ack,
                TcpFlags {
                    psh: true,
                    ack: true,
                    ..Default::default()
                },
                window,
                &[],
                &[byte],
            )?;
            let ip = self.ip_wrap(&tcp)?;
            let _ = state;
            if let Some(state) = self.states.get_mut(&host_port) {
                state.zwp_sent_at = Some(Instant::now());
                state.zwp_probes = state.zwp_probes.saturating_add(1);
                state.window_closed = window == 0;
                state.pending_ack = false;
            }
            ip
        };

        debug!("zero-window probe on hp={host_port}");
        self.log_packet(&ip)?;
        self.queue_packet(&ip);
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
    fn check_retransmissions(&mut self) -> Result<(), std::io::Error> {
        let host_ports: Vec<u16> = self.states.keys().cloned().collect();

        for hp in host_ports {
            // Decide what to do before borrowing mutably.
            enum Action {
                Kill,
                Retransmit { seq: u32, data: Arc<[u8]> },
                RetransmitFin { seq: u32 },
                None,
            }

            let action = match self.states.get(&hp) {
                Some(state) if state.status == ConnectionStatus::Connected => {
                    match state.unacked.front() {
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
                    }
                }
                Some(state) if state.status == ConnectionStatus::FinWait1 => {
                    match (state.fin_first_sent_at, state.fin_sent_at) {
                        (Some(first), _) if first.elapsed() >= RETRANSMIT_BUDGET => Action::Kill,
                        (_, Some(sent)) if sent.elapsed() >= state.rto => Action::RetransmitFin {
                            seq: state.seq.wrapping_sub(1),
                        },
                        _ => Action::None,
                    }
                }
                _ => Action::None,
            };

            match action {
                Action::Kill => {
                    warn!("hp={hp} unacknowledged for {RETRANSMIT_BUDGET:?}; closing");
                    let drop_now = if let Some(state) = self.states.get_mut(&hp) {
                        state.status = ConnectionStatus::Error(ErrorKind::TimedOut);
                        state.clear_buffers_on_error();
                        state.closing
                    } else {
                        false
                    };
                    if drop_now {
                        self.states.remove(&hp);
                    }
                }
                Action::Retransmit { seq, data } => {
                    debug!("retransmitting {} bytes for hp={hp}", data.len());

                    let (ip, window) = {
                        let Some(state) = self.states.get(&hp) else {
                            continue;
                        };
                        let window = self.advertised_window(state);
                        let tcp = TcpPacket::try_create(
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
                        )?;
                        (self.ip_wrap(&tcp)?, window)
                    };

                    if let Some(state) = self.states.get_mut(&hp) {
                        // RFC 6298 §5.5: back off on every RTO expiry and exit
                        // any in-progress NewReno fast recovery.
                        state.back_off_rto();
                        state.dup_acks = 0;
                        state.fast_recovery_end = None;
                        state.window_closed = window == 0;
                        state.pending_ack = false;
                        if let Some(seg) = state.unacked.front_mut() {
                            seg.retries += 1;
                            seg.sent_at = Instant::now();
                        }
                    }

                    self.log_packet(&ip)?;
                    self.queue_packet(&ip);
                }
                Action::RetransmitFin { seq } => {
                    debug!("retransmitting FIN for hp={hp}");

                    let (ip, window) = {
                        let Some(state) = self.states.get(&hp) else {
                            continue;
                        };
                        let window = self.advertised_window(state);
                        let tcp = TcpPacket::try_create(
                            self.host_ip,
                            self.peer_ip,
                            state.host_port,
                            state.peer_port,
                            seq,
                            state.ack,
                            TcpFlags {
                                fin: true,
                                ack: true,
                                ..Default::default()
                            },
                            window,
                            &[],
                            &[],
                        )?;
                        (self.ip_wrap(&tcp)?, window)
                    };

                    if let Some(state) = self.states.get_mut(&hp) {
                        state.back_off_rto();
                        state.fin_retries += 1;
                        state.fin_sent_at = Some(Instant::now());
                        state.window_closed = window == 0;
                        state.pending_ack = false;
                    }

                    self.log_packet(&ip)?;
                    self.queue_packet(&ip);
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
    /// without ever awaiting the transport and without heap-allocating IP or
    /// TCP/UDP header/payload copies.
    ///
    /// Reads routinely deliver several segments at once; draining them in one
    /// go is what lets an in-order burst be answered with a single cumulative
    /// ACK (while out-of-order segments still queue immediate duplicate ACKs).
    fn process_buffered_packets(&mut self) -> Result<(), std::io::Error> {
        // Temporarily move the receive buffer out by swapping the Vec header
        // (zero allocation, strictly synchronous with no `.await` points) so
        // each parsed packet can borrow its payload directly from `buf` while
        // mutably updating `self.states` / `self.outbox` / `self.udp_sockets`.
        let buf = std::mem::take(&mut self.read_buf);
        let res = (|| {
            loop {
                match Self::peek_buffered_packet(self.host_ip, &buf[self.head..self.tail]) {
                    IpParseError::Ok {
                        packet: (protocol, payload),
                        bytes_consumed,
                    } => {
                        if let Some(pcap) = &self.pcap {
                            crate::log_packet(pcap, &buf[self.head..self.head + bytes_consumed]);
                        }
                        self.head += bytes_consumed;
                        if self.head == self.tail {
                            // Buffer fully drained — reset to the front so the
                            // common case never needs to compact at all.
                            self.head = 0;
                            self.tail = 0;
                        }
                        match protocol {
                            p if p == ProtocolNumber::Tcp as u8 => {
                                self.process_tcp_packet_from_payload(payload)?;
                            }
                            p if p == ProtocolNumber::Udp as u8 => {
                                self.process_udp_packet(payload);
                            }
                            _ => {}
                        }
                    }
                    IpParseError::NotEnough => return Ok(()),
                    IpParseError::Invalid => {
                        let kind = if matches!(self.host_ip, IpAddr::V4(_)) {
                            "invalid IPv4 packet"
                        } else {
                            "invalid IPv6 packet"
                        };
                        return Err(std::io::Error::new(ErrorKind::InvalidData, kind));
                    }
                }
            }
        })();
        self.read_buf = buf;
        res
    }

    /// Wait for at least one packet from the transport, then synchronously
    /// drain every complete packet currently in the receive buffer.
    ///
    /// Used by the [`crate::handle::AdapterHandle`] driver loop: deliberately
    /// does **not** call `flush_acks` yet, so the driver can run `deliver` and
    /// `write_buffer_flush` first — allowing outgoing data segments to
    /// piggyback the acknowledgement and batching everything into one flush.
    pub(crate) async fn process_incoming(&mut self) -> Result<(), std::io::Error> {
        self.fill_at_least_one_packet().await?;
        self.process_buffered_packets()
    }

    /// Receive and process incoming packets, flushing ACKs afterwards, with a
    /// timer fallback for the single-task [`crate::stream::AdapterStream`]
    /// path.
    pub(crate) async fn process_tcp_packet(&mut self) -> Result<(), std::io::Error> {
        self.write_buffer_flush().await?;
        let fallback_wait = match self.next_deadline() {
            Some(d) => d
                .saturating_duration_since(Instant::now())
                .min(std::time::Duration::from_millis(500)),
            None => std::time::Duration::from_millis(500),
        };
        tokio::select! {
            r = self.process_incoming() => {
                r?;
                self.flush_acks().await
            }
            _ = crate::time::sleep(fallback_wait) => {
                self.write_buffer_flush().await
            }
        }
    }

    /// Parse an inbound UDP datagram and queue it if its destination port is
    /// bound
    fn process_udp_packet(&mut self, payload: &[u8]) {
        let udp = match UdpPacket::parse_ref(payload) {
            Ok(u) => u,
            Err(_) => return,
        };
        if let Some(queue) = self.udp_sockets.get_mut(&udp.destination_port) {
            trace!(
                "udp {} bytes -> local port {}",
                udp.payload.len(),
                udp.destination_port
            );
            let mut dropped = 0usize;
            while queue.len() >= MAX_UDP_QUEUE {
                queue.pop_front();
                dropped += 1;
            }
            if dropped > 0 {
                debug!(
                    "udp queue full on local port {}, dropped {dropped} oldest datagram(s)",
                    udp.destination_port
                );
            }
            queue.push_back(UdpDatagram {
                source_port: udp.source_port,
                destination_port: udp.destination_port,
                data: udp.payload.to_vec(),
            });
        }
    }

    /// Bind a local UDP port so inbound datagrams to it are queued.
    ///
    /// Passing `0` picks a free ephemeral port (`>= MIN_EPHEMERAL_PORT`), bounded
    /// so a saturated port table cannot spin forever.
    pub(crate) fn bind_udp(&mut self, port: u16) -> Result<u16, std::io::Error> {
        self.validate_ip_family()?;
        let port = if port == 0 {
            let mut chosen = None;
            for _ in 0..4096 {
                let p: u16 = rand::random();
                if p >= MIN_EPHEMERAL_PORT && !self.udp_sockets.contains_key(&p) {
                    chosen = Some(p);
                    break;
                }
            }
            chosen.ok_or_else(|| {
                std::io::Error::new(ErrorKind::AddrInUse, "no free local UDP port")
            })?
        } else {
            port
        };
        self.udp_sockets.entry(port).or_default();
        Ok(port)
    }

    pub(crate) fn unbind_udp(&mut self, port: u16) {
        self.udp_sockets.remove(&port);
    }

    /// Validate and frame a UDP datagram into a raw IP packet without touching
    /// the transport.
    ///
    /// Separated from [`Self::send_raw_packet`] so the handle driver can return
    /// caller-input validation errors (`ErrorKind::InvalidInput`, such as an
    /// oversized datagram or mismatched IP families) without tearing down the
    /// transport or sibling streams.
    pub(crate) fn build_udp_packet(
        &self,
        source_port: u16,
        destination_port: u16,
        data: &[u8],
    ) -> Result<Vec<u8>, std::io::Error> {
        self.validate_ip_family()?;
        let max_payload = if self.host_ip.is_ipv4() {
            crate::packets::MAX_IPV4_UDP_PAYLOAD
        } else {
            crate::packets::MAX_UDP_PAYLOAD
        };
        if data.len() > max_payload {
            return Err(std::io::Error::new(
                ErrorKind::InvalidInput,
                format!(
                    "UDP payload length {} exceeds maximum {max_payload}",
                    data.len()
                ),
            ));
        }
        let udp = UdpPacket::try_create(
            self.host_ip,
            self.peer_ip,
            source_port,
            destination_port,
            data,
        )?;
        self.ip_wrap_proto(&udp, ProtocolNumber::Udp)
    }

    /// Log and transmit an already-framed raw IP packet over the transport.
    pub(crate) async fn send_raw_packet(&mut self, ip: &[u8]) -> Result<(), std::io::Error> {
        self.log_packet(ip)?;
        self.send_packet(ip).await
    }

    /// Send a UDP datagram from `source_port` to the peer's `destination_port`.
    #[cfg(test)]
    pub(crate) async fn send_udp(
        &mut self,
        source_port: u16,
        destination_port: u16,
        data: &[u8],
    ) -> Result<(), std::io::Error> {
        let ip = self.build_udp_packet(source_port, destination_port, data)?;
        self.send_raw_packet(&ip).await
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
    /// In-order data / FIN / SYN-ACK record `pending_ack = true` so the caller
    /// can piggyback on outgoing data or coalesce a burst into one cumulative
    /// ACK. Out-of-order and duplicate segments immediately queue a duplicate
    /// ACK (RFC 5681 §4.2) so the peer's 3-dup-ACK fast retransmit still fires.
    fn process_tcp_packet_from_payload(&mut self, payload: &[u8]) -> Result<(), std::io::Error> {
        let res = TcpPacket::parse_ref(payload)?;
        let mut owe_ack = false;
        let mut immediate_ack = false;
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

        let mut saw_rst = false;
        let mut drop_closed_rst = false;
        if let Some(state) = self.states.get_mut(&res.destination_port) {
            // 5-tuple check: ignore segments whose source port does not match
            // the peer port this connection was opened to.
            if res.source_port != state.peer_port {
                trace!(
                    "ignoring segment from unexpected port {} (expected {}) on hp={}",
                    res.source_port, state.peer_port, res.destination_port
                );
                return Ok(());
            }

            // ------------------------------------------------------------------
            // RST: hard close. Handled before ACK/window/data so a reset never
            // triggers fast retransmit, updates windows, or queues ACKs.
            // ------------------------------------------------------------------
            if res.flags.rst {
                warn!("RST on hp={}", res.destination_port);
                state.status = if state.status == ConnectionStatus::WaitingForSyn {
                    ConnectionStatus::Error(ErrorKind::ConnectionRefused)
                } else {
                    ConnectionStatus::Error(ErrorKind::ConnectionReset)
                };
                state.clear_buffers_on_error();
                drop_closed_rst = state.closing;
                saw_rst = true;
            }
        }
        if saw_rst {
            if drop_closed_rst {
                self.states.remove(&res.destination_port);
            }
            return Ok(());
        }

        if let Some(state) = self.states.get_mut(&res.destination_port) {
            let old_peer_window = state.peer_window;
            let new_peer_window = if !res.flags.syn {
                let shift = state.peer_wscale.unwrap_or(0);
                (res.window_size as u32) << shift
            } else {
                old_peer_window
            };

            let is_keepalive = state.status.is_open_for_recv()
                && res.payload.is_empty()
                && !res.flags.fin
                && !res.flags.syn
                && res.sequence_number.wrapping_add(1) == state.ack;

            // ------------------------------------------------------------------
            // ACK processing: advance the unacked window (`Connected`) or
            // complete `FinWait1 -> FinWait2` once the peer ACKs our FIN.
            // ------------------------------------------------------------------
            if state.status == ConnectionStatus::FinWait1
                && res.flags.ack
                && res.acknowledgment_number == state.seq
            {
                state.status = ConnectionStatus::FinWait2;
                state.last_ack_seen = res.acknowledgment_number;
                state.fin_sent_at = None;
                state.fin_first_sent_at = None;
                debug!(
                    "peer ACKed our FIN on hp={} -> FinWait2",
                    res.destination_port
                );
            } else if state.status == ConnectionStatus::Connected && res.flags.ack {
                let ack_num = res.acknowledgment_number;

                if state.unacked.is_empty()
                    && state.zwp_probes > 0
                    && !state.write_buffer.is_empty()
                    && ack_num == state.seq.wrapping_add(1)
                {
                    // The peer accepted the 1-byte zero-window probe. Advance
                    // `seq` and pop the byte so we never re-probe it.
                    state.seq = state.seq.wrapping_add(1);
                    state.write_buffer.pop_front();
                    state.last_ack_seen = ack_num;
                    state.dup_acks = 0;
                    if state.write_buffer.is_empty() {
                        state.clear_persist();
                    } else {
                        state.zwp_probes = 0;
                        state.zwp_sent_at = Some(Instant::now());
                    }
                } else if seq_lte(ack_num, state.seq) {
                    let mut advanced = false;
                    let mut any_retransmitted = false;
                    let mut rtt_sample = None;
                    while let Some(seg) = state.unacked.front_mut() {
                        let seg_end = seg.seq.wrapping_add(seg.data.len() as u32);
                        if seq_lte(seg_end, ack_num) {
                            let popped = state.unacked.pop_front().unwrap();
                            state.bytes_in_flight =
                                state.bytes_in_flight.saturating_sub(popped.data.len());
                            // Karn's algorithm: if *any* segment covered by
                            // this cumulative ACK was retransmitted, skip the
                            // RTT observation entirely so recovery delay cannot
                            // poison `srtt`.
                            if popped.retries > 0 {
                                any_retransmitted = true;
                            } else {
                                rtt_sample = Some(popped.first_sent_at.elapsed());
                            }
                            advanced = true;
                        } else if seq_lt(seg.seq, ack_num) {
                            // Partial-segment ACK: the peer acknowledged a prefix
                            // of the head segment. Trim the acknowledged bytes so
                            // `bytes_in_flight`, `last_ack_seen`, RTO, and
                            // fast-retransmit advance on the remaining tail.
                            let acked = ack_num.wrapping_sub(seg.seq) as usize;
                            seg.seq = ack_num;
                            seg.data = Arc::from(&seg.data[acked..]);
                            state.bytes_in_flight = state.bytes_in_flight.saturating_sub(acked);
                            if seg.retries > 0 {
                                any_retransmitted = true;
                            } else {
                                rtt_sample = Some(seg.first_sent_at.elapsed());
                            }
                            advanced = true;
                            break;
                        } else {
                            break;
                        }
                    }

                    if !any_retransmitted && let Some(r) = rtt_sample {
                        state.observe_rtt(r);
                    }

                    if advanced {
                        state.dup_acks = 0;
                        state.last_ack_seen = ack_num;
                        if let Some(recover) = state.fast_recovery_end {
                            if seq_lte(recover, ack_num) {
                                // RFC 6582 §3.2 full ACK: every segment sent
                                // prior to entering fast recovery is now ACKed.
                                state.fast_recovery_end = None;
                                if let Some(next_head) = state.unacked.front_mut() {
                                    next_head.sent_at = Instant::now();
                                }
                            } else if let Some(seg) = state.unacked.front_mut() {
                                // RFC 6582 §3.2 partial ACK: another segment
                                // from the same window was lost — retransmit
                                // the new head immediately and restart its RTO
                                // without waiting for a timeout or 3 more dup-ACKs.
                                // (This stack has no dynamic cwnd/ssthresh, so
                                // §3.2's cwnd deflation/inflation steps do not apply.)
                                seg.retries += 1;
                                seg.sent_at = Instant::now();
                                fast_retransmit =
                                    Some((res.destination_port, seg.seq, seg.data.clone()));
                            } else {
                                state.fast_recovery_end = None;
                            }
                        } else if let Some(next_head) = state.unacked.front_mut() {
                            // RFC 6298 §5.3: restart the retransmission timer for
                            // the new head segment while keeping `first_sent_at`
                            // intact for `RETRANSMIT_BUDGET`.
                            next_head.sent_at = Instant::now();
                        }
                    } else if !res.flags.syn
                        && !res.flags.fin
                        && res.payload.is_empty()
                        && !is_keepalive
                        && new_peer_window == old_peer_window
                        && !state.unacked.is_empty()
                        && ack_num == state.last_ack_seen
                        && state
                            .unacked
                            .front()
                            .is_some_and(|head| head.seq == ack_num)
                    {
                        // RFC 5681 §2 & §3.2 / RFC 6582 §3.2: genuine duplicate
                        // ACK (same ACK number, no payload, no FIN/SYN, window
                        // unchanged, not a keepalive). Only enter fast recovery
                        // when not already recovering; subsequent drops in the
                        // same flight are recovered via NewReno partial ACKs.
                        state.dup_acks = state.dup_acks.saturating_add(1);
                        if state.fast_recovery_end.is_none()
                            && state.dup_acks == DUP_ACK_THRESHOLD
                            && let Some(seg) = state.unacked.front_mut()
                        {
                            state.fast_recovery_end = Some(state.seq);
                            seg.retries += 1;
                            seg.sent_at = Instant::now();
                            fast_retransmit =
                                Some((res.destination_port, seg.seq, seg.data.clone()));
                        }
                    }
                }
            }

            // Update peer's advertised receive window (Connected non-SYN only).
            if state.status == ConnectionStatus::Connected && !res.flags.syn {
                state.peer_window = new_peer_window;
                if state.peer_window > 0 {
                    // The window reopened; stop the persist timer.
                    state.clear_persist();
                }
            }

            match state.status {
                ConnectionStatus::WaitingForSyn => {
                    // We expect a SYN-ACK acknowledging our SYN (seq + 1).
                    if res.flags.syn
                        && res.flags.ack
                        && res.acknowledgment_number == state.seq.wrapping_add(1)
                    {
                        // SYN-ACK: peer's SYN consumes one seq number.
                        state.ack = res.sequence_number.wrapping_add(1);
                        // Our SYN consumed one sequence number on our side.
                        state.seq = state.seq.wrapping_add(1);
                        state.last_ack_seen = state.seq;
                        state.dup_acks = 0;
                        state.status = ConnectionStatus::Connected;
                        if let Some(r) = handshake_rtt {
                            state.observe_rtt(r);
                        }
                        state.peer_wscale = crate::packets::parse_window_scale(res.options);
                        state.peer_mss = crate::packets::parse_mss(res.options);
                        // RFC 7323 §2.2: the window field in SYN and SYN-ACK
                        // segments is never shifted; scaling applies starting
                        // with subsequent non-SYN segments.
                        state.peer_window = res.window_size as u32;
                        owe_ack = true;
                    }
                    // Anything else while waiting for SYN-ACK is ignored.
                }

                ConnectionStatus::Connected
                | ConnectionStatus::FinWait1
                | ConnectionStatus::FinWait2 => {
                    let seg_end = res.sequence_number.wrapping_add(res.payload.len() as u32);

                    if is_keepalive {
                        debug!("keep-alive on hp={}", res.destination_port);
                        owe_ack = true;
                    } else if !res.payload.is_empty() {
                        // ------------------------------------------------------
                        // Data segment: enforce in-order delivery.
                        // ------------------------------------------------------
                        if state.peer_fin {
                            // Peer already closed its write half; re-ACK without
                            // buffering or advancing `ack`.
                            immediate_ack = true;
                        } else if seq_lte(res.sequence_number, state.ack)
                            && seq_lt(state.ack, seg_end)
                        {
                            let skip = state.ack.wrapping_sub(res.sequence_number) as usize;
                            if skip > 0 {
                                debug!(
                                    "overlapping data seq={} expected={} hp={}",
                                    res.sequence_number, state.ack, res.destination_port
                                );
                            }
                            let fresh = &res.payload[skip..];
                            if state.closing {
                                // Local reader has closed; discard late inbound bytes while
                                // still advancing `ack` so the receive window never stalls
                                // the peer from delivering its FIN.
                                state.ack = state.ack.wrapping_add(fresh.len() as u32);
                            } else {
                                // Accept only what the window we advertised
                                // actually has room for. A peer that overruns it
                                // gets the excess re-sent later rather than making
                                // us buffer without limit; `ack` advances only
                                // over the bytes we kept, so the peer knows
                                // exactly where to resume.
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
                            }
                            owe_ack = true;
                        } else if seq_lt(res.sequence_number, state.ack) {
                            // Duplicate (already received): immediate re-ACK,
                            // never coalesced, never re-buffered.
                            debug!(
                                "duplicate data seq={} expected={} hp={}",
                                res.sequence_number, state.ack, res.destination_port
                            );
                            immediate_ack = true;
                        } else {
                            // Out-of-order: RFC 5681 §4.2 requires an immediate
                            // duplicate ACK per out-of-order segment so the peer
                            // can accumulate 3 dup-ACKs for fast retransmit.
                            debug!(
                                "out-of-order seq={} expected={} hp={}",
                                res.sequence_number, state.ack, res.destination_port
                            );
                            immediate_ack = true;
                        }
                    }

                    if res.flags.fin {
                        if !state.peer_fin && seg_end == state.ack {
                            // In-order FIN: the peer is done sending. Record the
                            // half-close and stay `Connected` — this is not an
                            // error, and anything already buffered in
                            // `read_buffer` still has to reach the reader.
                            state.ack = state.ack.wrapping_add(1);
                            state.peer_fin = true;
                            debug!("peer FIN on hp={}", res.destination_port);
                            owe_ack = true;
                        } else {
                            // Duplicate or out-of-order FIN: re-ACK current
                            // `state.ack` without incrementing it again.
                            immediate_ack = true;
                        }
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
            let (ip, window) = {
                let Some(state) = self.states.get(&hp) else {
                    return Ok(());
                };
                let window = self.advertised_window(state);
                let tcp = TcpPacket::try_create(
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
                )?;
                (self.ip_wrap(&tcp)?, window)
            };
            if let Some(state) = self.states.get_mut(&hp) {
                state.window_closed = window == 0;
                state.pending_ack = false;
            }
            self.log_packet(&ip)?;
            self.queue_packet(&ip);
        }

        if immediate_ack {
            if self
                .states
                .get(&res.destination_port)
                .is_some_and(|s| s.status.is_open_for_recv())
            {
                self.queue_ack(res.destination_port)?;
            }
        } else if owe_ack
            && let Some(state) = self.states.get_mut(&res.destination_port)
            && state.status.is_open_for_recv()
        {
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
            self.mss.min(self.max_tcp_payload()) as u16,
        ));
        options.extend_from_slice(&crate::packets::window_scale_option(OUR_WSCALE));
        // Options must be padded to a 4-byte boundary.
        while options.len() % 4 != 0 {
            options.push(1); // NOP
        }
        let tcp = TcpPacket::try_create(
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
        )?;
        let ip = self.ip_wrap(&tcp)?;
        self.log_packet(&ip)?;
        self.queue_packet(&ip);
        Ok(())
    }

    /// Queue a bare ACK for `host_port`. Does not touch the transport.
    fn queue_ack(&mut self, host_port: u16) -> Result<(), std::io::Error> {
        let (ip, window) = {
            let Some(state) = self.states.get(&host_port) else {
                return Err(std::io::Error::new(
                    ErrorKind::NotConnected,
                    "not connected",
                ));
            };
            let window = self.advertised_window(state);
            let tcp = TcpPacket::try_create(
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
            )?;
            (self.ip_wrap(&tcp)?, window)
        };
        if let Some(s) = self.states.get_mut(&host_port) {
            s.window_closed = window == 0;
            s.pending_ack = false;
        }
        self.log_packet(&ip)?;
        self.queue_packet(&ip);
        Ok(())
    }

    /// Queue one cumulative ACK for every connected stream that owes the peer
    /// an acknowledgement, then put them all on the wire together.
    pub(crate) async fn flush_acks(&mut self) -> Result<(), std::io::Error> {
        let owing: Vec<u16> = self
            .states
            .iter()
            .filter(|(_, s)| s.pending_ack && s.status.is_open_for_recv())
            .map(|(hp, _)| *hp)
            .collect();
        for hp in owing {
            self.queue_ack(hp)?;
        }
        self.reap_completed_closing();
        // Always flush, even with no ACK owed: processing a segment can queue
        // other packets — a fast retransmit or immediate dup-ACK — and returning
        // early here would leave them sitting in the outbox.
        self.flush_outbox().await
    }

    /// Queue a PSH segment and record it in the unacked queue.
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
        let window = self.advertised_window(state);
        let tcp = TcpPacket::try_create(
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
        )?;
        let ip = self.ip_wrap(&tcp)?;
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
            // This segment carries both `state.ack` and `window`, so it settles
            // any owed ACK for free and must refresh `window_closed` so a
            // piggybacked zero window still triggers a window update later.
            state.window_closed = window == 0;
            state.pending_ack = false;
        }

        self.log_packet(&ip)?;
        self.queue_packet(&ip);
        Ok(())
    }

    /// Inspect the leading bytes of `buf` for a complete IPv4/IPv6 packet,
    /// borrowing its transport payload slice without copying.
    fn peek_buffered_packet(host_ip: IpAddr, buf: &[u8]) -> IpParseError<(u8, &[u8])> {
        match host_ip {
            IpAddr::V4(_) => Ipv4Packet::parse_ref(buf),
            IpAddr::V6(_) => Ipv6Packet::parse_ref(buf),
        }
    }

    /// Read from the transport until `self.read_buf[self.head..self.tail]`
    /// contains at least one complete IP packet (cancel-safe: never advances
    /// `head` or takes `read_buf` across `.await`).
    async fn fill_at_least_one_packet(&mut self) -> Result<(), std::io::Error> {
        loop {
            match Self::peek_buffered_packet(self.host_ip, &self.read_buf[self.head..self.tail]) {
                IpParseError::Ok { .. } => return Ok(()),
                IpParseError::Invalid => {
                    let kind = if matches!(self.host_ip, IpAddr::V4(_)) {
                        "invalid IPv4 packet"
                    } else {
                        "invalid IPv6 packet"
                    };
                    return Err(std::io::Error::new(ErrorKind::InvalidData, kind));
                }
                IpParseError::NotEnough => {}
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

    fn log_packet(&self, packet: &[u8]) -> Result<(), std::io::Error> {
        if let Some(file) = &self.pcap {
            crate::log_packet(file, packet);
        }
        Ok(())
    }

    fn ip_wrap(&self, packet: &[u8]) -> Result<Vec<u8>, std::io::Error> {
        self.ip_wrap_proto(packet, ProtocolNumber::Tcp)
    }

    fn ip_wrap_proto(
        &self,
        packet: &[u8],
        protocol: ProtocolNumber,
    ) -> Result<Vec<u8>, std::io::Error> {
        match (self.host_ip, self.peer_ip) {
            (IpAddr::V4(src), IpAddr::V4(dst)) => {
                Ipv4Packet::try_create(src, dst, protocol, 255, packet)
            }
            (IpAddr::V6(src), IpAddr::V6(dst)) => {
                Ipv6Packet::try_create(src, dst, protocol, 255, packet)
            }
            _ => Err(std::io::Error::new(
                ErrorKind::InvalidInput,
                "host_ip and peer_ip must be the same IP version",
            )),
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
        let syn_ack_window = 10u16; // RFC 7323 §2.2: unscaled on SYN-ACK (= 10 bytes).
        let peer_raw_window = 2u16; // scaled on subsequent non-SYN ACKs: 2 << 4 = 32 bytes.

        // Drive connect() while we manually act as the peer.
        let (hp_result, (peer_hp, initial_seq)) = tokio::join!(adapter.connect(PEER_PORT), async {
            let syn = read_pkt(&mut test_rx).await;
            assert!(syn.flags.syn);
            let hp = syn.source_port;
            let initial_seq = syn.sequence_number.wrapping_add(1);

            // SYN-ACK with WSopt and a small unscaled window.
            let wscale_opt = crate::packets::window_scale_option(peer_wscale);
            let tcp = TcpPacket::create(
                IpAddr::V6(PEER_IP),
                IpAddr::V6(HOST_IP),
                PEER_PORT,
                hp,
                PEER_ISN,
                initial_seq,
                TcpFlags {
                    syn: true,
                    ack: true,
                    ..Default::default()
                },
                syn_ack_window,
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
            (hp, initial_seq)
        });
        let hp = hp_result.expect("connect failed");
        assert_eq!(hp, peer_hp);

        // 1) Immediately after SYN-ACK, the window must be UNSCALED (10 bytes,
        // NOT 10 << 4 = 160 bytes) per RFC 7323 §2.2.
        adapter.queue_send(&[b'a'; 100], hp).unwrap();
        adapter.write_buffer_flush().await.unwrap();

        let first = read_pkt(&mut test_rx).await;
        assert_eq!(
            first.payload.len(),
            syn_ack_window as usize,
            "SYN-ACK window must not be shifted by peer_wscale"
        );
        let blocked = tokio::time::timeout(Duration::from_millis(10), read_pkt(&mut test_rx)).await;
        assert!(
            blocked.is_err(),
            "must hold remaining bytes beyond unscaled SYN-ACK window"
        );

        // 2) Now ACK those 10 bytes in a non-SYN segment with raw window=2.
        // Scaling kicks in here: 2 << 4 = 32 bytes.
        let ack_next = initial_seq.wrapping_add(10);
        let tcp = TcpPacket::create(
            IpAddr::V6(PEER_IP),
            IpAddr::V6(HOST_IP),
            PEER_PORT,
            hp,
            PEER_DATA_ISN,
            ack_next,
            TcpFlags {
                ack: true,
                ..Default::default()
            },
            peer_raw_window,
            &[],
            &[],
        );
        let ip =
            crate::packets::Ipv6Packet::create(PEER_IP, HOST_IP, ProtocolNumber::Tcp, 255, &tcp);
        test_tx.write_all(&ip).await.unwrap();
        adapter.process_tcp_packet().await.unwrap();
        adapter.write_buffer_flush().await.unwrap();

        // With scaled peer_window=32 and mss=10, we expect 3 full segments (30
        // bytes) plus one short segment (2 bytes) = 32 bytes on the wire; the
        // remaining 58 bytes must be held.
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

            let outcomes = adapter.poll_connects();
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

        // Must NOT fire at 0ms — wait one RTO so an in-flight window update
        // gets a chance to arrive before probing.
        assert!(
            tokio::time::timeout(Duration::ZERO, read_pkt(&mut test_rx))
                .await
                .is_err(),
            "zero-window probe must not fire at 0ms"
        );

        tokio::time::advance(MIN_RTO + Duration::from_millis(10)).await;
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
        assert!(
            tokio::time::timeout(Duration::ZERO, read_pkt(&mut test_rx))
                .await
                .is_err(),
            "second probe fired too early"
        );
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

        // Three ACKs that do not advance and keep the advertised window
        // unchanged (RFC 5681 §2): the peer keeps asking for `lost_seq`.
        for i in 0..DUP_ACK_THRESHOLD {
            test_tx
                .write_all(&peer_ack_win(hp, lost_seq, u16::MAX - 1))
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

        // Further duplicate ACKs for the same lost segment must NOT trigger a
        // retransmit storm before the ACK advances or RTO expires.
        for _ in 0..6 {
            test_tx
                .write_all(&peer_ack_win(hp, lost_seq, u16::MAX - 1))
                .await
                .unwrap();
            adapter.process_tcp_packet().await.unwrap();
            assert!(
                tokio::time::timeout(Duration::ZERO, read_pkt(&mut test_rx))
                    .await
                    .is_err(),
                "fast retransmit must not fire repeatedly on subsequent dup-ACKs"
            );
        }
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
        let settled = adapter.poll_connects();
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

        let wscale_opt = crate::packets::window_scale_option(0);
        let hp = handshake_with_opts(&mut adapter, &mut test_rx, &mut test_tx, &wscale_opt).await;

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
        tokio::time::advance(MIN_RTO + Duration::from_millis(10)).await;
        adapter.write_buffer_flush().await.unwrap();
        let probe = read_pkt(&mut test_rx).await;
        assert!(
            !probe.flags.fin,
            "FIN was sent while queued data was still unsent"
        );

        // Reopen the window; the data goes out, but FIN must STILL wait until
        // the peer acknowledges the in-flight segment (so a lost final segment
        // can still be retransmitted).
        test_tx
            .write_all(&peer_ack_win(hp, probe.sequence_number, 4096))
            .await
            .unwrap();
        adapter.process_tcp_packet().await.unwrap();
        adapter.write_buffer_flush().await.unwrap();

        let data_pkt = read_pkt(&mut test_rx).await;
        assert_eq!(data_pkt.payload, b"important");
        assert!(
            !data_pkt.flags.fin,
            "data packet should go out before the FIN"
        );
        assert!(
            tokio::time::timeout(Duration::ZERO, read_pkt(&mut test_rx))
                .await
                .is_err(),
            "FIN must wait for `unacked` to be acknowledged before closing state"
        );

        let data_end = data_pkt
            .sequence_number
            .wrapping_add(data_pkt.payload.len() as u32);
        // Once the peer acknowledges the final data, the FIN follows immediately.
        test_tx
            .write_all(&peer_ack_win(hp, data_end, 4096))
            .await
            .unwrap();
        adapter.process_tcp_packet().await.unwrap();
        adapter.write_buffer_flush().await.unwrap();

        let fin = read_pkt(&mut test_rx).await;
        assert!(fin.flags.fin, "expected FIN once all data was acknowledged");
        assert_eq!(
            fin.sequence_number, data_end,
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

    /// A full send window is written out in a *single* `poll_write` + `poll_flush`
    /// call rather than once per MSS-sized segment.
    #[tokio::test]
    async fn full_window_is_written_as_one_batch() {
        use std::sync::atomic::Ordering;

        let (adapter_end, test_end) = tokio::io::duplex(1 << 20);
        let (mut test_rx, mut test_tx) = tokio::io::split(test_end);
        let (transport, writes, flushes) = CountingTransport::new(adapter_end);
        let mut adapter = Adapter::new(
            Box::new(transport),
            IpAddr::V6(HOST_IP),
            IpAddr::V6(PEER_IP),
        );

        let hp = handshake(&mut adapter, &mut test_rx, &mut test_tx).await;
        writes.store(0, Ordering::Relaxed);
        flushes.store(0, Ordering::Relaxed);

        // Several MSS worth of data in one go.
        let mss = DEFAULT_MSS;
        let payload = vec![5u8; mss * 6];
        adapter.queue_send(&payload, hp).unwrap();
        adapter.write_buffer_flush().await.unwrap();

        assert_eq!(
            writes.load(Ordering::Relaxed),
            1,
            "6 MSS segments must coalesce into a single transport write"
        );
        assert_eq!(
            flushes.load(Ordering::Relaxed),
            1,
            "6 MSS segments must coalesce into a single transport flush"
        );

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
        assert_eq!(segments, 6);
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

    // ------------------------------------------------------------------
    // Review blocker regression gates
    // ------------------------------------------------------------------

    /// Blocker #2 (RFC 5681 §4.2): a burst of out-of-order segments must emit
    /// one duplicate ACK per out-of-order segment, never coalesced into one.
    #[tokio::test]
    async fn out_of_order_burst_emits_dup_ack_per_segment() {
        let (adapter_end, test_end) = tokio::io::duplex(1 << 18);
        let (mut test_rx, mut test_tx) = tokio::io::split(test_end);
        let mut adapter = Adapter::new(
            Box::new(TestTransport(adapter_end)),
            IpAddr::V6(HOST_IP),
            IpAddr::V6(PEER_IP),
        );

        let hp = handshake(&mut adapter, &mut test_rx, &mut test_tx).await;

        // Segment #0 is missing; segments #1..=#4 arrive in one transport read.
        const N: u32 = 4;
        let mut batch = Vec::new();
        for i in 1..=N {
            batch.extend_from_slice(&peer_ipv6_pkt(
                hp,
                PEER_DATA_ISN + i * 100,
                0,
                TcpFlags {
                    psh: true,
                    ack: true,
                    ..Default::default()
                },
                &[0x42u8; 100],
            ));
        }
        test_tx.write_all(&batch).await.unwrap();
        adapter.process_tcp_packet().await.unwrap();

        for idx in 0..N {
            let ack = tokio::time::timeout(Duration::from_millis(200), read_pkt(&mut test_rx))
                .await
                .unwrap_or_else(|_| panic!("missing dup-ACK #{idx} for out-of-order burst"));
            assert!(ack.flags.ack);
            assert_eq!(ack.acknowledgment_number, PEER_DATA_ISN);
        }
    }

    /// Blocker #3: when a piggybacked PSH segment advertises window == 0,
    /// `window_closed` must still be recorded so draining `read_buffer` emits
    /// a proactive Window Update.
    #[tokio::test]
    async fn piggybacked_zero_window_still_triggers_window_update() {
        let (adapter_end, test_end) = tokio::io::duplex(1 << 18);
        let (mut test_rx, mut test_tx) = tokio::io::split(test_end);
        let mut adapter = Adapter::new(
            Box::new(TestTransport(adapter_end)),
            IpAddr::V6(HOST_IP),
            IpAddr::V6(PEER_IP),
        );
        adapter.set_recv_window(4096);
        let hp = handshake(&mut adapter, &mut test_rx, &mut test_tx).await;

        // Fill our entire receive window, leaving `pending_ack = true`.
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
                &vec![9u8; 4096],
            ))
            .unwrap();

        // Outgoing data piggybacks the ACK with window == 0 and clears `pending_ack`.
        adapter.queue_send(b"reply", hp).unwrap();
        adapter.write_buffer_flush().await.unwrap();
        let psh = read_pkt(&mut test_rx).await;
        assert_eq!(psh.payload, b"reply");
        assert_eq!(
            psh.window_size, 0,
            "piggybacked segment must advertise zero window"
        );

        // Draining via `recv` must proactively emit a Window Update.
        let got = adapter.recv(hp).await.unwrap();
        assert_eq!(got.len(), 4096);

        let update = tokio::time::timeout(Duration::from_millis(200), read_pkt(&mut test_rx))
            .await
            .expect("no proactive Window Update after piggybacked zero window");
        assert!(update.flags.ack);
        assert!(update.window_size > 0);
    }

    /// Blocker #4: a bogus peer MSS of 0 must not stall segmentation, and a
    /// RST arriving in the same batch as data must not trigger a trailing ACK.
    #[tokio::test]
    async fn zero_peer_mss_and_same_batch_rst_are_handled_safely() {
        let (adapter_end, test_end) = tokio::io::duplex(1 << 18);
        let (mut test_rx, mut test_tx) = tokio::io::split(test_end);
        let mut adapter = Adapter::new(
            Box::new(TestTransport(adapter_end)),
            IpAddr::V6(HOST_IP),
            IpAddr::V6(PEER_IP),
        );
        adapter.set_mss(0); // clamped to >= 1

        let mss0 = crate::packets::mss_option(0);
        let hp = handshake_with_opts(&mut adapter, &mut test_rx, &mut test_tx, &mss0).await;

        adapter.queue_send(b"x", hp).unwrap();
        adapter.write_buffer_flush().await.unwrap();
        let seg = read_pkt(&mut test_rx).await;
        assert_eq!(seg.payload, b"x", "MSS=0 must not stall sending");

        // Same-batch data + RST: must not send any ACK for the reset stream.
        let mut burst = peer_ipv6_pkt(
            hp,
            PEER_DATA_ISN,
            0,
            TcpFlags {
                psh: true,
                ack: true,
                ..Default::default()
            },
            b"abc",
        );
        burst.extend_from_slice(&peer_ipv6_pkt(
            hp,
            PEER_DATA_ISN + 3,
            0,
            TcpFlags {
                rst: true,
                ..Default::default()
            },
            &[],
        ));
        test_tx.write_all(&burst).await.unwrap();
        adapter.process_tcp_packet().await.unwrap();

        assert!(
            tokio::time::timeout(Duration::ZERO, read_pkt(&mut test_rx))
                .await
                .is_err(),
            "no ACK may be emitted after RST in the same burst"
        );
        assert_eq!(
            adapter.get_status(hp).unwrap(),
            ConnectionStatus::Error(ErrorKind::ConnectionReset)
        );
        // Writing to an errored connection must fail with ConnectionReset.
        let err = adapter.queue_send(b"more", hp).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ConnectionReset);
    }

    /// Blocker #7: closing a non-Connected stream (`WaitingForSyn` or `Error`)
    /// must not emit a FIN, and a closing stream stuck on `peer_window == 0`
    /// must be reaped once `close_timeout` elapses rather than leaking forever.
    #[tokio::test]
    async fn close_non_connected_emits_no_fin_and_zero_window_close_expires() {
        tokio::time::pause();

        let (adapter_end, test_end) = tokio::io::duplex(1 << 18);
        let (mut test_rx, mut test_tx) = tokio::io::split(test_end);
        let mut adapter = Adapter::new(
            Box::new(TestTransport(adapter_end)),
            IpAddr::V6(HOST_IP),
            IpAddr::V6(PEER_IP),
        );
        adapter.set_close_timeout(Duration::from_millis(500));

        // 1) Closing while WaitingForSyn sends no FIN.
        let hp_syn = adapter.begin_connect(PEER_PORT).unwrap();
        adapter.write_buffer_flush().await.unwrap();
        let _syn = read_pkt(&mut test_rx).await;
        adapter.close(hp_syn).await.unwrap();
        assert!(
            tokio::time::timeout(Duration::ZERO, read_pkt(&mut test_rx))
                .await
                .is_err(),
            "closing a WaitingForSyn connection must not send a FIN"
        );
        assert!(adapter.get_status(hp_syn).is_err());

        // 2) Closing an Error (RST) stream sends no FIN.
        let hp_rst = handshake(&mut adapter, &mut test_rx, &mut test_tx).await;
        test_tx
            .write_all(&peer_ipv6_pkt(
                hp_rst,
                PEER_DATA_ISN,
                0,
                TcpFlags {
                    rst: true,
                    ..Default::default()
                },
                &[],
            ))
            .await
            .unwrap();
        adapter.process_tcp_packet().await.unwrap();
        adapter.close(hp_rst).await.unwrap();
        assert!(
            tokio::time::timeout(Duration::ZERO, read_pkt(&mut test_rx))
                .await
                .is_err(),
            "closing an errored connection must not send a FIN"
        );

        // 3) Closing while peer_window == 0 reaps state after close_timeout.
        let hp_zw = handshake(&mut adapter, &mut test_rx, &mut test_tx).await;
        test_tx.write_all(&peer_ack_win(hp_zw, 0, 0)).await.unwrap();
        adapter.process_tcp_packet().await.unwrap();
        adapter.queue_send(b"stuck", hp_zw).unwrap();
        adapter.close(hp_zw).await.unwrap();
        assert!(adapter.get_status(hp_zw).is_ok());

        tokio::time::advance(Duration::from_millis(600)).await;
        adapter.write_buffer_flush().await.unwrap();
        assert!(
            adapter.get_status(hp_zw).is_err(),
            "closing connection stuck on peer_window == 0 must be reaped after close_timeout"
        );
    }

    /// Blocker #8 (RFC 7323 §2.2): when the peer omits Window Scale from its
    /// SYN-ACK, our advertised window must be unscaled (`free.min(u16::MAX)`),
    /// NOT right-shifted by `OUR_WSCALE`.
    #[tokio::test]
    async fn unscaled_window_advertised_when_peer_omits_wscale() {
        let (adapter_end, test_end) = tokio::io::duplex(1 << 18);
        let (mut test_rx, mut test_tx) = tokio::io::split(test_end);
        let mut adapter = Adapter::new(
            Box::new(TestTransport(adapter_end)),
            IpAddr::V6(HOST_IP),
            IpAddr::V6(PEER_IP),
        );
        adapter.set_recv_window(16 * 1024);

        // Plain handshake omits WSCALE from SYN-ACK.
        let hp = handshake(&mut adapter, &mut test_rx, &mut test_tx).await;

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
                &[1u8; 4096],
            ))
            .await
            .unwrap();
        adapter.process_tcp_packet().await.unwrap();

        let ack = read_pkt(&mut test_rx).await;
        assert_eq!(
            ack.window_size,
            (16 * 1024 - 4096) as u16,
            "without negotiated WSCALE, window must be advertised unscaled"
        );
    }

    /// Blocker #10 / SWS hysteresis: after a zero window, freeing a tiny slice
    /// below the SWS threshold must NOT emit a Window Update; freeing at least
    /// `min(MSS, recv_window / 2)` does.
    #[tokio::test]
    async fn sws_hysteresis_waits_for_threshold_before_reopening_window() {
        let (adapter_end, test_end) = tokio::io::duplex(1 << 18);
        let (mut test_rx, mut test_tx) = tokio::io::split(test_end);
        let mut adapter = Adapter::new(
            Box::new(TestTransport(adapter_end)),
            IpAddr::V6(HOST_IP),
            IpAddr::V6(PEER_IP),
        );
        adapter.set_recv_window(4096);
        let hp = handshake(&mut adapter, &mut test_rx, &mut test_tx).await;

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
                &vec![0xau8; 4096],
            ))
            .await
            .unwrap();
        adapter.process_tcp_packet().await.unwrap();
        let zero_ack = read_pkt(&mut test_rx).await;
        assert_eq!(zero_ack.window_size, 0);

        // Drain only 100 bytes (< min(1220, 2048)): must NOT reopen yet.
        let _ = adapter.uncache(100, hp).unwrap();
        adapter.send_window_updates().await.unwrap();
        assert!(
            tokio::time::timeout(Duration::ZERO, read_pkt(&mut test_rx))
                .await
                .is_err(),
            "SWS hysteresis must suppress tiny window updates"
        );

        // Drain another 1200 bytes (total free = 1300 >= 1220): must reopen.
        let _ = adapter.uncache(1200, hp).unwrap();
        adapter.send_window_updates().await.unwrap();
        let reopen = read_pkt(&mut test_rx).await;
        assert_eq!(reopen.window_size, 1300);
    }

    /// Blocker #11 (ZWP): must not probe while `unacked` is non-empty, and when
    /// the peer accepts the 1-byte probe (`ack == seq + 1` with `win = 0`),
    /// `seq` advances and the next probe carries the following byte.
    #[tokio::test]
    async fn zwp_waits_for_unacked_and_advances_seq_when_probe_accepted() {
        tokio::time::pause();

        let (adapter_end, test_end) = tokio::io::duplex(1 << 18);
        let (mut test_rx, mut test_tx) = tokio::io::split(test_end);
        let mut adapter = Adapter::new(
            Box::new(TestTransport(adapter_end)),
            IpAddr::V6(HOST_IP),
            IpAddr::V6(PEER_IP),
        );
        let hp = handshake(&mut adapter, &mut test_rx, &mut test_tx).await;

        // Send a segment so `unacked` is non-empty, then peer shuts window.
        adapter.queue_send(b"hello", hp).unwrap();
        adapter.write_buffer_flush().await.unwrap();
        let seg1 = read_pkt(&mut test_rx).await;
        let seg1_end = seg1.sequence_number.wrapping_add(5);

        // Peer advertises win=0 WITHOUT ACKing seg1, and we queue more data.
        test_tx
            .write_all(&peer_ack_win(hp, seg1.sequence_number, 0))
            .await
            .unwrap();
        adapter.process_tcp_packet().await.unwrap();
        adapter.queue_send(b"XY", hp).unwrap();
        adapter.write_buffer_flush().await.unwrap();

        // No probe while `unacked` is non-empty.
        assert!(
            tokio::time::timeout(Duration::ZERO, read_pkt(&mut test_rx))
                .await
                .is_err(),
            "ZWP must not fire while unacked segments remain"
        );

        // Peer ACKs seg1 with win=0; now `unacked` is empty and ZWP arms.
        test_tx
            .write_all(&peer_ack_win(hp, seg1_end, 0))
            .await
            .unwrap();
        adapter.process_tcp_packet().await.unwrap();
        adapter.write_buffer_flush().await.unwrap(); // arms ZWP
        tokio::time::advance(MIN_RTO + Duration::from_millis(10)).await;
        adapter.write_buffer_flush().await.unwrap();

        let probe1 = read_pkt(&mut test_rx).await;
        assert_eq!(probe1.payload, b"X");
        assert_eq!(probe1.sequence_number, seg1_end);

        // Peer accepts that 1 byte (`ack == seg1_end + 1`) while still win=0!
        test_tx
            .write_all(&peer_ack_win(hp, seg1_end.wrapping_add(1), 0))
            .await
            .unwrap();
        adapter.process_tcp_packet().await.unwrap();
        tokio::time::advance(MIN_RTO + Duration::from_millis(10)).await;
        adapter.write_buffer_flush().await.unwrap();

        let probe2 = read_pkt(&mut test_rx).await;
        assert_eq!(
            probe2.payload, b"Y",
            "after peer accepted the 1st probe byte, next probe must carry the next byte"
        );
        assert_eq!(probe2.sequence_number, seg1_end.wrapping_add(1));
    }

    /// Blocker #11 (Fast Retransmit + Karn cumulative ACK + 5-tuple / SYN-ACK /
    /// duplicate FIN / WaitingForSyn RST):
    /// - Window updates never count as dup-ACKs.
    /// - Cumulative ACK over a retransmitted + fresh segment skips `observe_rtt`.
    /// - Wrong source port, bad SYN-ACK ack_num, and duplicate FIN are safe.
    #[tokio::test]
    async fn protocol_guards_karn_window_updates_five_tuple_and_dup_fin() {
        tokio::time::pause();

        let (adapter_end, test_end) = tokio::io::duplex(1 << 18);
        let (mut test_rx, mut test_tx) = tokio::io::split(test_end);
        let mut adapter = Adapter::new(
            Box::new(TestTransport(adapter_end)),
            IpAddr::V6(HOST_IP),
            IpAddr::V6(PEER_IP),
        );
        adapter.set_mss(4);

        // 1) WaitingForSyn + bad SYN-ACK ack_num ignored; RST -> ConnectionRefused.
        let hp_refused = adapter.begin_connect(PEER_PORT).unwrap();
        adapter.write_buffer_flush().await.unwrap();
        let syn = read_pkt(&mut test_rx).await;
        test_tx
            .write_all(&peer_ipv6_pkt(
                hp_refused,
                PEER_ISN,
                syn.sequence_number.wrapping_add(99), // wrong ack_num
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
        assert_eq!(
            adapter.get_status(hp_refused).unwrap(),
            ConnectionStatus::WaitingForSyn,
            "SYN-ACK with wrong acknowledgment_number must be ignored"
        );
        test_tx
            .write_all(&peer_ipv6_pkt(
                hp_refused,
                PEER_ISN,
                0,
                TcpFlags {
                    rst: true,
                    ..Default::default()
                },
                &[],
            ))
            .await
            .unwrap();
        adapter.process_tcp_packet().await.unwrap();
        let outcomes = adapter.poll_connects();
        assert_eq!(
            outcomes[0].result.as_ref().unwrap_err().kind(),
            ErrorKind::ConnectionRefused
        );

        // 2) Connected stream: window-updating ACKs must NOT trigger fast retransmit.
        let hp = handshake(&mut adapter, &mut test_rx, &mut test_tx).await;
        adapter.queue_send(b"AAAABBBB", hp).unwrap();
        adapter.write_buffer_flush().await.unwrap();
        let s1 = read_pkt(&mut test_rx).await;
        let s2 = read_pkt(&mut test_rx).await;
        assert_eq!(s1.payload, b"AAAA");
        assert_eq!(s2.payload, b"BBBB");

        for w in [1000u16, 2000, 3000, 4000] {
            test_tx
                .write_all(&peer_ack_win(hp, s1.sequence_number, w))
                .await
                .unwrap();
            adapter.process_tcp_packet().await.unwrap();
        }
        assert!(
            tokio::time::timeout(Duration::ZERO, read_pkt(&mut test_rx))
                .await
                .is_err(),
            "window updates must not be counted as duplicate ACKs"
        );

        // 3) Karn cumulative ACK: let s1 retransmit after 500ms, then send a
        // cumulative ACK covering both s1 (retries=1) and s2 (retries=0).
        // `srtt` must NOT jump up to 500ms+.
        let srtt_before = adapter.states[&hp].srtt;
        tokio::time::advance(Duration::from_millis(500)).await;
        adapter.write_buffer_flush().await.unwrap();
        let _retry_s1 = read_pkt(&mut test_rx).await;
        // Advance less than the backed-off 400ms RTO so we don't fire a second
        // retransmit before the cumulative ACK arrives (700ms after original send).
        tokio::time::advance(Duration::from_millis(200)).await;
        let both_end = s2.sequence_number.wrapping_add(4);
        test_tx
            .write_all(&peer_ack_win(hp, both_end, 4000))
            .await
            .unwrap();
        adapter.process_tcp_packet().await.unwrap();
        assert_eq!(
            adapter.states[&hp].srtt, srtt_before,
            "cumulative ACK covering a retransmitted segment must not poison srtt"
        );

        // 4) Wrong source port ignored (even a RST from another port).
        test_tx
            .write_all(&peer_ipv6_pkt_from(
                PEER_PORT + 1,
                hp,
                PEER_DATA_ISN,
                0,
                TcpFlags {
                    rst: true,
                    ..Default::default()
                },
                &[],
            ))
            .await
            .unwrap();
        adapter.process_tcp_packet().await.unwrap();
        assert_eq!(
            adapter.get_status(hp).unwrap(),
            ConnectionStatus::Connected,
            "segment from wrong peer port must be ignored"
        );

        // 5) Duplicate FIN must NOT advance `state.ack` twice.
        for _ in 0..2 {
            test_tx
                .write_all(&peer_ipv6_pkt(
                    hp,
                    PEER_DATA_ISN,
                    both_end,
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
            let ack = read_pkt(&mut test_rx).await;
            assert_eq!(
                ack.acknowledgment_number,
                PEER_DATA_ISN + 1,
                "duplicate FIN must keep ack at FIN + 1"
            );
        }
    }

    /// Closing connection encountering peer RST or retransmit-budget expiry
    /// (`Action::Kill`) must be reaped immediately instead of having `closing`
    /// cleared and leaking its port/state forever.
    #[tokio::test]
    async fn closing_connection_reaped_on_rst_and_retransmit_kill() {
        // 1) Closing connection hits peer RST while unacked data is in flight.
        {
            let (adapter_end, test_end) = tokio::io::duplex(1 << 18);
            let (mut test_rx, mut test_tx) = tokio::io::split(test_end);
            let mut adapter = Adapter::new(
                Box::new(TestTransport(adapter_end)),
                IpAddr::V6(HOST_IP),
                IpAddr::V6(PEER_IP),
            );
            let hp = handshake(&mut adapter, &mut test_rx, &mut test_tx).await;
            adapter.queue_send(b"pending", hp).unwrap();
            adapter.write_buffer_flush().await.unwrap();
            let psh = read_pkt(&mut test_rx).await;
            assert_eq!(psh.payload, b"pending");

            adapter.begin_close(hp).unwrap();
            assert!(adapter.states[&hp].closing);

            test_tx
                .write_all(&peer_ipv6_pkt(
                    hp,
                    PEER_DATA_ISN,
                    psh.sequence_number,
                    TcpFlags {
                        rst: true,
                        ..Default::default()
                    },
                    &[],
                ))
                .await
                .unwrap();
            adapter.process_tcp_packet().await.unwrap();
            assert!(
                !adapter.states.contains_key(&hp),
                "closing state leaked after peer RST"
            );
        }

        // 2) Closing connection hits retransmit budget expiry (Action::Kill).
        {
            let (adapter_end, test_end) = tokio::io::duplex(1 << 18);
            let (mut test_rx, mut test_tx) = tokio::io::split(test_end);
            let mut adapter = Adapter::new(
                Box::new(TestTransport(adapter_end)),
                IpAddr::V6(HOST_IP),
                IpAddr::V6(PEER_IP),
            );
            let hp = handshake(&mut adapter, &mut test_rx, &mut test_tx).await;
            adapter.queue_send(b"doomed", hp).unwrap();
            adapter.write_buffer_flush().await.unwrap();
            let _psh = read_pkt(&mut test_rx).await;

            adapter.begin_close(hp).unwrap();
            assert!(adapter.states[&hp].closing);

            // Age `first_sent_at` past RETRANSMIT_BUDGET so `check_retransmissions`
            // triggers `Action::Kill`.
            let expired = Instant::now() - RETRANSMIT_BUDGET - Duration::from_secs(1);
            adapter.states.get_mut(&hp).unwrap().unacked[0].first_sent_at = expired;
            adapter.write_buffer_flush().await.unwrap();
            assert!(
                !adapter.states.contains_key(&hp),
                "closing state leaked after Action::Kill"
            );
        }
    }

    /// Reopening a zero receive window via `write_buffer_flush` works both on
    /// the single-task `uncache` + `process_tcp_packet` path (no silent stall)
    /// and piggybacks onto outgoing PSH data without emitting a redundant bare
    /// ACK ahead of the PSH.
    #[tokio::test]
    async fn window_reopen_in_write_buffer_flush_piggybacks_and_unstalls_single_task() {
        let (adapter_end, test_end) = tokio::io::duplex(1 << 18);
        let (mut test_rx, mut test_tx) = tokio::io::split(test_end);
        let mut adapter = Adapter::new(
            Box::new(TestTransport(adapter_end)),
            IpAddr::V6(HOST_IP),
            IpAddr::V6(PEER_IP),
        );
        adapter.set_recv_window(16 * 1024);
        let (hp_res, (peer_hp, initial_seq)) = tokio::join!(adapter.connect(PEER_PORT), async {
            let syn = read_pkt(&mut test_rx).await;
            let hp = syn.source_port;
            let init_seq = syn.sequence_number.wrapping_add(1);
            test_tx
                .write_all(&peer_ipv6_pkt(
                    hp,
                    PEER_ISN,
                    init_seq,
                    TcpFlags {
                        syn: true,
                        ack: true,
                        ..Default::default()
                    },
                    &[],
                ))
                .await
                .unwrap();
            let _ack = read_pkt(&mut test_rx).await;
            (hp, init_seq)
        });
        let hp = hp_res.unwrap();
        assert_eq!(hp, peer_hp);

        // Fill recv_window to advertise window=0.
        let chunk = vec![0xabu8; 16 * 1024];
        test_tx
            .write_all(&peer_ipv6_pkt(
                hp,
                PEER_DATA_ISN,
                initial_seq,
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
        let zero_ack = read_pkt(&mut test_rx).await;
        assert_eq!(zero_ack.window_size, 0);
        assert!(adapter.states[&hp].window_closed);

        // Drain via `uncache` (as `AdapterStream::poll_read` does) AND queue
        // outbound data. `write_buffer_flush` must emit a single PSH+ACK carrying
        // the reopened window, NOT a bare ACK before the PSH.
        let drained = adapter.uncache(16 * 1024, hp).unwrap();
        assert_eq!(drained.len(), 16 * 1024);
        adapter.queue_send(b"reply", hp).unwrap();
        adapter.write_buffer_flush().await.unwrap();

        let pkt = read_pkt(&mut test_rx).await;
        assert_eq!(pkt.payload, b"reply");
        assert!(pkt.window_size > 0, "PSH should carry reopened window");
        assert!(
            tokio::time::timeout(Duration::from_millis(30), read_pkt(&mut test_rx))
                .await
                .is_err(),
            "must not emit an extra bare window-update ACK after piggybacked PSH"
        );
    }

    #[tokio::test]
    async fn udp_queue_bounds_per_port_and_drops_oldest() {
        let (adapter_end, _test_end) = tokio::io::duplex(64 * 1024);
        let mut adapter = Adapter::new(
            Box::new(TestTransport(adapter_end)),
            IpAddr::V6(HOST_IP),
            IpAddr::V6(PEER_IP),
        );
        let local_port = adapter.bind_udp(5555).unwrap();
        assert_eq!(local_port, 5555);

        let total = MAX_UDP_QUEUE + 40;
        for i in 0..total {
            let udp = UdpPacket::create(
                IpAddr::V6(PEER_IP),
                IpAddr::V6(HOST_IP),
                4000,
                local_port,
                &(i as u32).to_be_bytes(),
            );
            adapter.process_udp_packet(&udp);
        }

        let drained = adapter.udp_drain();
        assert_eq!(drained.len(), MAX_UDP_QUEUE);
        let seqs: Vec<u32> = drained
            .iter()
            .map(|d| u32::from_be_bytes(d.data.as_slice().try_into().unwrap()))
            .collect();
        let expected: Vec<u32> = (40..total as u32).collect();
        assert_eq!(
            seqs, expected,
            "UDP queue must retain the newest MAX_UDP_QUEUE datagrams and drop the oldest"
        );
    }

    #[tokio::test]
    async fn bind_udp_zero_bounds_attempts_and_errors_when_ephemeral_ports_exhausted() {
        let (adapter_end, _test_end) = tokio::io::duplex(64 * 1024);
        let mut adapter = Adapter::new(
            Box::new(TestTransport(adapter_end)),
            IpAddr::V6(HOST_IP),
            IpAddr::V6(PEER_IP),
        );

        let chosen = adapter.bind_udp(0).expect("free table must yield a port");
        assert!(chosen >= MIN_EPHEMERAL_PORT);
        assert!(adapter.udp_sockets.contains_key(&chosen));

        // Exhaust every ephemeral port so bind_udp(0) must terminate cleanly with AddrInUse.
        for port in MIN_EPHEMERAL_PORT..=u16::MAX {
            adapter.udp_sockets.entry(port).or_default();
        }
        let err = adapter
            .bind_udp(0)
            .expect_err("saturated UDP port table must return AddrInUse instead of spinning");
        assert_eq!(err.kind(), ErrorKind::AddrInUse);
    }

    #[tokio::test]
    async fn write_buffer_flush_interleaves_streams_round_robin_and_rotates_cursor() {
        let (adapter_end, test_end) = tokio::io::duplex(1 << 18);
        let (mut test_rx, mut test_tx) = tokio::io::split(test_end);
        let mut adapter = Adapter::new(
            Box::new(TestTransport(adapter_end)),
            IpAddr::V6(HOST_IP),
            IpAddr::V6(PEER_IP),
        );
        adapter.set_mss(100);

        let hp1 = handshake(&mut adapter, &mut test_rx, &mut test_tx).await;
        let hp2 = handshake(&mut adapter, &mut test_rx, &mut test_tx).await;
        assert_ne!(hp1, hp2);
        let (lo, hi) = if hp1 < hp2 { (hp1, hp2) } else { (hp2, hp1) };

        // Queue 3 MSS-sized segments on each stream simultaneously.
        adapter.queue_send(&[0x11; 300], lo).unwrap();
        adapter.queue_send(&[0x22; 300], hi).unwrap();
        adapter.write_buffer_flush().await.unwrap();

        let mut ports = Vec::with_capacity(6);
        for _ in 0..6 {
            let pkt = read_pkt(&mut test_rx).await;
            assert_eq!(pkt.payload.len(), 100);
            ports.push(pkt.source_port);
        }
        // Strict round-robin alternation (starting with `lo` since `flush_cursor == 0`).
        assert_eq!(
            ports,
            vec![lo, hi, lo, hi, lo, hi],
            "expected round-robin segment interleaving across concurrent streams"
        );

        // `flush_cursor` ended on `hi`, so on the next flush `lo` still comes right after `hi`
        // (wrap-around). Now send ONLY on `lo` so `flush_cursor` advances to `lo`, then queue
        // 1 segment on both and verify `hi` goes first on the following flush.
        adapter.queue_send(&[0x33; 100], lo).unwrap();
        adapter.write_buffer_flush().await.unwrap();
        let single = read_pkt(&mut test_rx).await;
        assert_eq!(single.source_port, lo);

        adapter.queue_send(&[0x44; 100], lo).unwrap();
        adapter.queue_send(&[0x55; 100], hi).unwrap();
        adapter.write_buffer_flush().await.unwrap();
        let next1 = read_pkt(&mut test_rx).await;
        let next2 = read_pkt(&mut test_rx).await;
        assert_eq!(
            (next1.source_port, next2.source_port),
            (hi, lo),
            "flush_cursor must rotate so the previously unserved port starts next"
        );
    }

    #[tokio::test]
    async fn newreno_partial_ack_retransmits_second_lost_segment_immediately() {
        let (adapter_end, test_end) = tokio::io::duplex(1 << 18);
        let (mut test_rx, mut test_tx) = tokio::io::split(test_end);
        let mut adapter = Adapter::new(
            Box::new(TestTransport(adapter_end)),
            IpAddr::V6(HOST_IP),
            IpAddr::V6(PEER_IP),
        );
        adapter.set_mss(100);

        let hp = handshake(&mut adapter, &mut test_rx, &mut test_tx).await;
        let mut payload = Vec::with_capacity(500);
        for seg_idx in 1u8..=5 {
            payload.extend(std::iter::repeat_n(seg_idx, 100));
        }
        adapter.queue_send(&payload, hp).unwrap();
        adapter.write_buffer_flush().await.unwrap();

        let mut sent = Vec::with_capacity(5);
        for _ in 0..5 {
            sent.push(read_pkt(&mut test_rx).await);
        }
        let s1_seq = sent[0].sequence_number;
        let s2_seq = sent[1].sequence_number;
        let recover_seq = sent[4].sequence_number.wrapping_add(100);

        let send_ack = |ack_num: u32| {
            peer_ipv6_pkt(
                hp,
                PEER_DATA_ISN,
                ack_num,
                TcpFlags {
                    ack: true,
                    ..Default::default()
                },
                &[],
            )
        };

        // Simulate S1 and S2 dropped while S3, S4, S5 arrive -> 3 dup-ACKs for S1.
        for _ in 0..DUP_ACK_THRESHOLD {
            test_tx.write_all(&send_ack(s1_seq)).await.unwrap();
        }
        adapter.process_incoming().await.unwrap();
        adapter.flush_outbox().await.unwrap();

        let rtx1 = tokio::time::timeout(Duration::from_millis(100), read_pkt(&mut test_rx))
            .await
            .expect("3 dup-ACKs must fast-retransmit S1");
        assert_eq!(rtx1.sequence_number, s1_seq);
        assert_eq!(rtx1.payload, vec![1u8; 100]);
        assert_eq!(adapter.states[&hp].fast_recovery_end, Some(recover_seq));

        // Peer receives S1 and sends a partial ACK for S2 (below `recover_seq`).
        // NewReno must immediately retransmit S2 without waiting for RTO (MIN_RTO = 200 ms).
        test_tx.write_all(&send_ack(s2_seq)).await.unwrap();
        adapter.process_incoming().await.unwrap();
        adapter.flush_outbox().await.unwrap();

        let rtx2 = tokio::time::timeout(Duration::from_millis(50), read_pkt(&mut test_rx))
            .await
            .expect("NewReno partial ACK must immediately retransmit S2 without waiting for RTO");
        assert_eq!(rtx2.sequence_number, s2_seq);
        assert_eq!(rtx2.payload, vec![2u8; 100]);
        assert_eq!(adapter.states[&hp].fast_recovery_end, Some(recover_seq));

        // Peer receives S2 and cumulatively ACKs S2..S5 (`recover_seq`) -> exits fast recovery.
        test_tx.write_all(&send_ack(recover_seq)).await.unwrap();
        adapter.process_incoming().await.unwrap();
        adapter.flush_outbox().await.unwrap();

        assert_eq!(adapter.states[&hp].fast_recovery_end, None);
        assert!(adapter.states[&hp].unacked.is_empty());
        assert!(
            tokio::time::timeout(Duration::from_millis(30), read_pkt(&mut test_rx))
                .await
                .is_err(),
            "full ACK exiting fast recovery must not emit spurious retransmissions"
        );
    }

    #[tokio::test]
    async fn partial_segment_ack_trims_head_segment_advances_window_and_retransmits_only_unacked_tail()
     {
        let (adapter_end, test_end) = tokio::io::duplex(1 << 18);
        let (mut test_rx, mut test_tx) = tokio::io::split(test_end);
        let mut adapter = Adapter::new(
            Box::new(TestTransport(adapter_end)),
            IpAddr::V6(HOST_IP),
            IpAddr::V6(PEER_IP),
        );
        adapter.set_mss(100);
        adapter.set_send_window(200);

        let hp = handshake(&mut adapter, &mut test_rx, &mut test_tx).await;
        let payload: Vec<u8> = (0..250usize).map(|i| ((i % 251) + 1) as u8).collect();
        adapter.queue_send(&payload, hp).unwrap();
        adapter.write_buffer_flush().await.unwrap();

        let seg1 = read_pkt(&mut test_rx).await;
        let seg2 = read_pkt(&mut test_rx).await;
        let s0 = seg1.sequence_number;
        assert_eq!(seg1.payload, payload[0..100]);
        assert_eq!(seg2.sequence_number, s0.wrapping_add(100));
        assert_eq!(seg2.payload, payload[100..200]);
        assert_eq!(adapter.states[&hp].bytes_in_flight, 200);
        assert_eq!(adapter.states[&hp].write_buffer.len(), 50);

        let send_ack = |ack_num: u32| {
            peer_ipv6_pkt(
                hp,
                PEER_DATA_ISN,
                ack_num,
                TcpFlags {
                    ack: true,
                    ..Default::default()
                },
                &[],
            )
        };

        // 1) Partial-segment ACK for first 40 bytes of seg1: trims head, shrinks bytes_in_flight,
        //    and frees 40 bytes of send_window so queued data advances immediately.
        test_tx
            .write_all(&send_ack(s0.wrapping_add(40)))
            .await
            .unwrap();
        adapter.process_incoming().await.unwrap();
        {
            let st = &adapter.states[&hp];
            assert_eq!(st.unacked.len(), 2);
            assert_eq!(st.unacked[0].seq, s0.wrapping_add(40));
            assert_eq!(st.unacked[0].data.as_ref(), &payload[40..100]);
            assert_eq!(st.bytes_in_flight, 160);
            assert_eq!(st.last_ack_seen, s0.wrapping_add(40));
            assert_eq!(st.dup_acks, 0);
        }

        adapter.write_buffer_flush().await.unwrap();
        let seg3 = tokio::time::timeout(Duration::from_millis(100), read_pkt(&mut test_rx))
            .await
            .expect("freed 40 bytes of send_window must emit seg3");
        assert_eq!(seg3.sequence_number, s0.wrapping_add(200));
        assert_eq!(seg3.payload, payload[200..240]);
        assert_eq!(adapter.states[&hp].bytes_in_flight, 200);

        // 2) Three duplicate ACKs at `s0 + 40` fast-retransmit ONLY the remaining 60-byte tail.
        for _ in 0..DUP_ACK_THRESHOLD {
            test_tx
                .write_all(&send_ack(s0.wrapping_add(40)))
                .await
                .unwrap();
        }
        adapter.process_incoming().await.unwrap();
        adapter.flush_outbox().await.unwrap();
        let rtx1 = tokio::time::timeout(Duration::from_millis(100), read_pkt(&mut test_rx))
            .await
            .expect("3 dup-ACKs at trimmed head seq must fast-retransmit unacked tail");
        assert_eq!(rtx1.sequence_number, s0.wrapping_add(40));
        assert_eq!(rtx1.payload, payload[40..100]);

        // 3) ACK at `s0 + 150` finishes seg1 AND acknowledges the first 50 bytes of seg2;
        //    still in fast recovery (`s0 + 150 < s0 + 240`), so NewReno retransmits ONLY seg2's tail.
        test_tx
            .write_all(&send_ack(s0.wrapping_add(150)))
            .await
            .unwrap();
        adapter.process_incoming().await.unwrap();
        adapter.flush_outbox().await.unwrap();
        {
            let st = &adapter.states[&hp];
            assert_eq!(st.unacked.len(), 2);
            assert_eq!(st.unacked[0].seq, s0.wrapping_add(150));
            assert_eq!(st.unacked[0].data.as_ref(), &payload[150..200]);
            assert_eq!(st.bytes_in_flight, 90);
        }
        let rtx2 = tokio::time::timeout(Duration::from_millis(100), read_pkt(&mut test_rx))
            .await
            .expect("NewReno partial ACK must retransmit trimmed seg2 tail");
        assert_eq!(rtx2.sequence_number, s0.wrapping_add(150));
        assert_eq!(rtx2.payload, payload[150..200]);

        // 4) Flush final 10 bytes and cumulatively ACK everything.
        adapter.write_buffer_flush().await.unwrap();
        let seg4 = read_pkt(&mut test_rx).await;
        assert_eq!(seg4.sequence_number, s0.wrapping_add(240));
        assert_eq!(seg4.payload, payload[240..250]);

        test_tx
            .write_all(&send_ack(s0.wrapping_add(250)))
            .await
            .unwrap();
        adapter.process_incoming().await.unwrap();
        assert!(adapter.states[&hp].unacked.is_empty());
        assert_eq!(adapter.states[&hp].bytes_in_flight, 0);
        assert_eq!(adapter.states[&hp].fast_recovery_end, None);
    }

    #[tokio::test]
    async fn partial_segment_ack_wraps_cleanly_across_u32_max() {
        let (adapter_end, test_end) = tokio::io::duplex(1 << 18);
        let (mut test_rx, mut test_tx) = tokio::io::split(test_end);
        let mut adapter = Adapter::new(
            Box::new(TestTransport(adapter_end)),
            IpAddr::V6(HOST_IP),
            IpAddr::V6(PEER_IP),
        );
        adapter.set_mss(100);

        let hp = handshake(&mut adapter, &mut test_rx, &mut test_tx).await;
        let start_seq = u32::MAX - 39; // 40 bytes before wrap, 60 bytes after wrap
        {
            let st = adapter.states.get_mut(&hp).unwrap();
            st.seq = start_seq;
            st.last_ack_seen = start_seq;
        }
        let payload: Vec<u8> = (0..100u8).collect();
        adapter.queue_send(&payload, hp).unwrap();
        adapter.write_buffer_flush().await.unwrap();
        let seg = read_pkt(&mut test_rx).await;
        assert_eq!(seg.sequence_number, start_seq);

        // Acknowledge 50 bytes crossing u32::MAX -> 0 (new head seq = 10).
        let partial_ack = start_seq.wrapping_add(50);
        assert_eq!(partial_ack, 10);
        test_tx
            .write_all(&peer_ipv6_pkt(
                hp,
                PEER_DATA_ISN,
                partial_ack,
                TcpFlags {
                    ack: true,
                    ..Default::default()
                },
                &[],
            ))
            .await
            .unwrap();
        adapter.process_incoming().await.unwrap();
        {
            let st = &adapter.states[&hp];
            assert_eq!(st.unacked.len(), 1);
            assert_eq!(st.unacked[0].seq, 10);
            assert_eq!(st.unacked[0].data.as_ref(), &payload[50..100]);
            assert_eq!(st.bytes_in_flight, 50);
        }

        // Complete the remaining 50 bytes (final ack = 60).
        test_tx
            .write_all(&peer_ipv6_pkt(
                hp,
                PEER_DATA_ISN,
                start_seq.wrapping_add(100),
                TcpFlags {
                    ack: true,
                    ..Default::default()
                },
                &[],
            ))
            .await
            .unwrap();
        adapter.process_incoming().await.unwrap();
        assert!(adapter.states[&hp].unacked.is_empty());
        assert_eq!(adapter.states[&hp].bytes_in_flight, 0);
    }

    #[tokio::test]
    async fn flush_outbox_times_out_when_transport_stalls() {
        use std::pin::Pin;
        use std::task::{Context, Poll};
        use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

        #[derive(Debug)]
        struct StalledWriteTransport;

        impl AsyncRead for StalledWriteTransport {
            fn poll_read(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                _buf: &mut ReadBuf<'_>,
            ) -> Poll<std::io::Result<()>> {
                Poll::Pending
            }
        }

        impl AsyncWrite for StalledWriteTransport {
            fn poll_write(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                _buf: &[u8],
            ) -> Poll<std::io::Result<usize>> {
                Poll::Pending
            }

            fn poll_flush(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
            ) -> Poll<std::io::Result<()>> {
                Poll::Pending
            }

            fn poll_shutdown(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
            ) -> Poll<std::io::Result<()>> {
                Poll::Pending
            }
        }

        let mut adapter = Adapter::new(
            Box::new(StalledWriteTransport),
            IpAddr::V6(HOST_IP),
            IpAddr::V6(PEER_IP),
        );
        adapter.set_write_timeout(Duration::from_millis(40));
        adapter.queue_packet(&[0x60; 40]);

        let err = tokio::time::timeout(Duration::from_secs(1), adapter.write_buffer_flush())
            .await
            .expect("flush_outbox must not hang past write_timeout")
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::TimedOut);
    }

    #[tokio::test]
    async fn half_close_fin_wait1_retransmits_lost_fin_transitions_to_fin_wait2_and_receives_data_and_peer_fin()
     {
        let (adapter_end, test_end) = tokio::io::duplex(1 << 18);
        let (mut test_rx, mut test_tx) = tokio::io::split(test_end);
        let mut adapter = Adapter::new(
            Box::new(TestTransport(adapter_end)),
            IpAddr::V6(HOST_IP),
            IpAddr::V6(PEER_IP),
        );

        let hp = handshake(&mut adapter, &mut test_rx, &mut test_tx).await;
        let req = b"GET /status HTTP/1.1\r\n\r\n";
        adapter.queue_send(req, hp).unwrap();
        adapter.write_buffer_flush().await.unwrap();
        let data_seg = read_pkt(&mut test_rx).await;
        assert_eq!(data_seg.payload, req);
        let data_end = data_seg.sequence_number.wrapping_add(req.len() as u32);

        // Request write-half shutdown while `req` is still unacked: must stay Connected
        // until `req` is ACKed, and refuse further writes immediately.
        adapter.begin_shutdown_write(hp).unwrap();
        assert_eq!(adapter.states[&hp].status, ConnectionStatus::Connected);
        let late_err = adapter
            .queue_send(b"late", hp)
            .expect_err("writes after begin_shutdown_write must fail");
        assert_eq!(late_err.kind(), ErrorKind::BrokenPipe);

        // Peer ACKs `req` -> adapter sends FIN at `data_end`, advances `seq` to `data_end + 1`,
        // and enters `FinWait1` without dropping connection state.
        test_tx
            .write_all(&peer_ipv6_pkt(
                hp,
                PEER_DATA_ISN,
                data_end,
                TcpFlags {
                    ack: true,
                    ..Default::default()
                },
                &[],
            ))
            .await
            .unwrap();
        adapter.process_incoming().await.unwrap();
        adapter.write_buffer_flush().await.unwrap();
        let fin_pkt = tokio::time::timeout(Duration::from_millis(100), read_pkt(&mut test_rx))
            .await
            .expect("FIN must be emitted once unacked data drains");
        assert!(fin_pkt.flags.fin && fin_pkt.flags.ack);
        assert_eq!(fin_pkt.sequence_number, data_end);
        assert_eq!(adapter.states[&hp].status, ConnectionStatus::FinWait1);
        assert_eq!(adapter.states[&hp].seq, data_end.wrapping_add(1));

        // Simulate lost FIN: expire RTO and verify FIN retransmits at `data_end` (not `data_end + 1`).
        {
            let st = adapter.states.get_mut(&hp).unwrap();
            st.fin_sent_at = Some(Instant::now() - st.rto - Duration::from_millis(10));
        }
        adapter.write_buffer_flush().await.unwrap();
        let fin_rtx = tokio::time::timeout(Duration::from_millis(100), read_pkt(&mut test_rx))
            .await
            .expect("lost FIN in FinWait1 must retransmit on RTO");
        assert!(fin_rtx.flags.fin && fin_rtx.flags.ack);
        assert_eq!(fin_rtx.sequence_number, data_end);
        assert_eq!(adapter.states[&hp].fin_retries, 1);

        // While still in `FinWait1`, peer sends response chunk 1 before ACKing our FIN.
        let chunk1 = b"HTTP/1.1 200 OK\r\n";
        test_tx
            .write_all(&peer_ipv6_pkt(
                hp,
                PEER_DATA_ISN,
                data_end,
                TcpFlags {
                    psh: true,
                    ack: true,
                    ..Default::default()
                },
                chunk1,
            ))
            .await
            .unwrap();
        adapter.process_incoming().await.unwrap();
        adapter.write_buffer_flush().await.unwrap();
        let ack1 = tokio::time::timeout(Duration::from_millis(100), read_pkt(&mut test_rx))
            .await
            .expect("data received in FinWait1 must be ACKed");
        assert!(ack1.flags.ack && !ack1.flags.fin);
        assert_eq!(
            ack1.acknowledgment_number,
            PEER_DATA_ISN.wrapping_add(chunk1.len() as u32)
        );
        assert_eq!(adapter.states[&hp].status, ConnectionStatus::FinWait1);

        // Peer ACKs our FIN (`data_end + 1`) -> `FinWait1` transitions to `FinWait2`.
        let chunk1_end = PEER_DATA_ISN.wrapping_add(chunk1.len() as u32);
        test_tx
            .write_all(&peer_ipv6_pkt(
                hp,
                chunk1_end,
                data_end.wrapping_add(1),
                TcpFlags {
                    ack: true,
                    ..Default::default()
                },
                &[],
            ))
            .await
            .unwrap();
        adapter.process_incoming().await.unwrap();
        assert_eq!(adapter.states[&hp].status, ConnectionStatus::FinWait2);
        assert!(adapter.states[&hp].fin_sent_at.is_none());

        // In `FinWait2`, peer sends response chunk 2 + peer FIN.
        let chunk2 = b"\r\nbody";
        test_tx
            .write_all(&peer_ipv6_pkt(
                hp,
                chunk1_end,
                data_end.wrapping_add(1),
                TcpFlags {
                    psh: true,
                    fin: true,
                    ack: true,
                    ..Default::default()
                },
                chunk2,
            ))
            .await
            .unwrap();
        adapter.process_incoming().await.unwrap();
        adapter.write_buffer_flush().await.unwrap();
        let ack_peer_fin = tokio::time::timeout(Duration::from_millis(100), read_pkt(&mut test_rx))
            .await
            .expect("peer FIN in FinWait2 must be ACKed");
        assert!(ack_peer_fin.flags.ack && !ack_peer_fin.flags.fin);
        assert_eq!(
            ack_peer_fin.acknowledgment_number,
            chunk1_end.wrapping_add(chunk2.len() as u32 + 1)
        );

        // All bytes received across FinWait1 + FinWait2 are delivered, followed by clean EOF.
        let got = adapter.uncache(1024, hp).unwrap();
        assert_eq!(got, b"HTTP/1.1 200 OK\r\n\r\nbody");
        assert!(adapter.read_exhausted(hp));

        // Final `begin_close` drops state cleanly without emitting a duplicate FIN.
        adapter.begin_close(hp).unwrap();
        adapter.flush_outbox().await.unwrap();
        assert!(!adapter.states.contains_key(&hp));
        assert!(
            tokio::time::timeout(Duration::from_millis(30), read_pkt(&mut test_rx))
                .await
                .is_err(),
            "closing a FinWait2 stream must not emit a duplicate FIN"
        );
    }

    #[tokio::test]
    async fn try_new_and_send_paths_reject_mismatched_ip_families_without_panicking() {
        let v4 = IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 1));
        let v4_peer = IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 2));
        let v6 = IpAddr::V6(HOST_IP);
        let v6_peer = IpAddr::V6(PEER_IP);

        // `Adapter::try_new` rejects mixed families with InvalidInput and accepts matching pairs.
        for (host, peer) in [(v4, v6_peer), (v6, v4_peer)] {
            let (a, _b) = tokio::io::duplex(1024);
            let err = Adapter::try_new(Box::new(TestTransport(a)), host, peer)
                .expect_err("try_new must reject mismatched IP families");
            assert_eq!(err.kind(), ErrorKind::InvalidInput);
        }
        for (host, peer) in [(v4, v4_peer), (v6, v6_peer)] {
            let (a, _b) = tokio::io::duplex(1024);
            let adapter = Adapter::try_new(Box::new(TestTransport(a)), host, peer)
                .expect("try_new must accept matching IP families");
            assert_eq!(adapter.host_ip(), host);
            assert_eq!(adapter.peer_ip(), peer);
        }

        // Legacy `Adapter::new` with mismatched families must return InvalidInput on send/connect/bind
        // instead of panicking or leaking connection state.
        for (host, peer) in [(v4, v6_peer), (v6, v4_peer)] {
            let (a, _b) = tokio::io::duplex(1024);
            let mut adapter = Adapter::new(Box::new(TestTransport(a)), host, peer);

            let err = adapter
                .begin_connect(PEER_PORT)
                .expect_err("begin_connect with mismatched IPs must fail");
            assert_eq!(err.kind(), ErrorKind::InvalidInput);
            assert!(adapter.states.is_empty());
            assert!(adapter.pending_connects.is_empty());

            let err = adapter
                .bind_udp(0)
                .expect_err("bind_udp with mismatched IPs must fail");
            assert_eq!(err.kind(), ErrorKind::InvalidInput);
            assert!(adapter.udp_sockets.is_empty());

            let err = adapter
                .send_udp(40000, 50000, b"hello")
                .await
                .expect_err("send_udp with mismatched IPs must fail");
            assert_eq!(err.kind(), ErrorKind::InvalidInput);
        }
    }

    #[tokio::test]
    async fn send_udp_enforces_ip_family_payload_upper_bounds() {
        // 1) IPv6 accepts MAX_UDP_PAYLOAD (65527) and rejects MAX_UDP_PAYLOAD + 1 (65528).
        {
            let (adapter_end, test_end) = tokio::io::duplex(1 << 18);
            let (mut test_rx, _test_tx) = tokio::io::split(test_end);
            let mut adapter = Adapter::try_new(
                Box::new(TestTransport(adapter_end)),
                IpAddr::V6(HOST_IP),
                IpAddr::V6(PEER_IP),
            )
            .unwrap();

            let over = vec![0xEEu8; crate::packets::MAX_UDP_PAYLOAD + 1];
            let err = adapter
                .send_udp(40001, 50001, &over)
                .await
                .expect_err("IPv6 UDP payload > 65527 must fail");
            assert_eq!(err.kind(), ErrorKind::InvalidInput);

            let exact = vec![0x42u8; crate::packets::MAX_UDP_PAYLOAD];
            adapter
                .send_udp(40001, 50001, &exact)
                .await
                .expect("IPv6 MAX_UDP_PAYLOAD must succeed");

            let mut hdr = [0u8; 40];
            test_rx.read_exact(&mut hdr).await.unwrap();
            let plen = u16::from_be_bytes([hdr[4], hdr[5]]) as usize;
            assert_eq!(plen, usize::from(u16::MAX));
            let mut body = vec![0u8; plen];
            test_rx.read_exact(&mut body).await.unwrap();
            let udp = crate::packets::UdpPacket::parse(&body).unwrap();
            assert_eq!(udp.length, u16::MAX);
            assert_eq!(udp.payload.len(), crate::packets::MAX_UDP_PAYLOAD);
        }

        // 2) IPv4 accepts MAX_IPV4_UDP_PAYLOAD (65507) and rejects MAX_IPV4_UDP_PAYLOAD + 1 (65508).
        {
            let (adapter_end, test_end) = tokio::io::duplex(1 << 18);
            let (mut test_rx, _test_tx) = tokio::io::split(test_end);
            let mut adapter = Adapter::try_new(
                Box::new(TestTransport(adapter_end)),
                IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 1)),
                IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 2)),
            )
            .unwrap();

            let over = vec![0xEEu8; crate::packets::MAX_IPV4_UDP_PAYLOAD + 1];
            let err = adapter
                .send_udp(40002, 50002, &over)
                .await
                .expect_err("IPv4 UDP payload > 65507 must fail");
            assert_eq!(err.kind(), ErrorKind::InvalidInput);

            let exact = vec![0x77u8; crate::packets::MAX_IPV4_UDP_PAYLOAD];
            adapter
                .send_udp(40002, 50002, &exact)
                .await
                .expect("IPv4 MAX_IPV4_UDP_PAYLOAD must succeed");

            let mut hdr = [0u8; 20];
            test_rx.read_exact(&mut hdr).await.unwrap();
            let total_len = u16::from_be_bytes([hdr[2], hdr[3]]) as usize;
            assert_eq!(total_len, usize::from(u16::MAX));
            let mut body = vec![0u8; total_len - 20];
            test_rx.read_exact(&mut body).await.unwrap();
            let udp = crate::packets::UdpPacket::parse(&body).unwrap();
            assert_eq!(
                udp.length as usize,
                8 + crate::packets::MAX_IPV4_UDP_PAYLOAD
            );
            assert_eq!(udp.payload.len(), crate::packets::MAX_IPV4_UDP_PAYLOAD);
        }
    }

    /// Calling `begin_close` while in `FinWait1` must NOT drop connection state:
    /// our unacknowledged FIN continues retransmitting until ACKed, late peer
    /// data is discarded while advancing ACK, and the peer's FIN is ACKed
    /// before reaping the state.
    #[tokio::test]
    async fn begin_close_in_fin_wait_1_keeps_retransmitting_fin_and_acks_late_peer_fin() {
        tokio::time::pause();

        let (adapter_end, test_end) = tokio::io::duplex(1 << 18);
        let (mut test_rx, mut test_tx) = tokio::io::split(test_end);
        let mut adapter = Adapter::new(
            Box::new(TestTransport(adapter_end)),
            IpAddr::V6(HOST_IP),
            IpAddr::V6(PEER_IP),
        );
        let hp = handshake(&mut adapter, &mut test_rx, &mut test_tx).await;

        adapter.begin_shutdown_write(hp).unwrap();
        adapter.write_buffer_flush().await.unwrap();
        let fin1 = read_pkt(&mut test_rx).await;
        assert!(fin1.flags.fin && fin1.flags.ack);
        assert_eq!(adapter.states[&hp].status, ConnectionStatus::FinWait1);
        let fin_seq = fin1.sequence_number;

        // Caller drops the handle before our FIN is ACKed.
        adapter.begin_close(hp).unwrap();
        assert!(
            adapter.states.contains_key(&hp),
            "begin_close in FinWait1 must retain state until FIN is ACKed"
        );
        assert!(adapter.states[&hp].closing);
        assert_eq!(adapter.states[&hp].status, ConnectionStatus::FinWait1);

        // Advance past RTO: FIN MUST still be retransmitted with the same seq.
        let rto = adapter.states[&hp].rto;
        tokio::time::advance(rto + Duration::from_millis(1)).await;
        adapter.write_buffer_flush().await.unwrap();
        let fin_retx = tokio::time::timeout(Duration::from_millis(50), read_pkt(&mut test_rx))
            .await
            .expect("closing FinWait1 must continue retransmitting unacked FIN");
        assert!(fin_retx.flags.fin && fin_retx.flags.ack);
        assert_eq!(fin_retx.sequence_number, fin_seq);

        // Peer receives retransmitted FIN, ACKs it, and sends late data + peer FIN.
        let late = b"late-peer-body";
        test_tx
            .write_all(&peer_ipv6_pkt(
                hp,
                PEER_DATA_ISN,
                fin_seq.wrapping_add(1),
                TcpFlags {
                    psh: true,
                    fin: true,
                    ack: true,
                    ..Default::default()
                },
                late,
            ))
            .await
            .unwrap();
        adapter.process_incoming().await.unwrap();
        assert!(
            adapter.states[&hp].read_buffer.is_empty(),
            "late data on closing stream must be discarded, not buffered"
        );
        adapter.write_buffer_flush().await.unwrap();

        let final_ack = tokio::time::timeout(Duration::from_millis(50), read_pkt(&mut test_rx))
            .await
            .expect("peer FIN arriving on closing FinWait1/2 must be ACKed");
        assert!(final_ack.flags.ack && !final_ack.flags.fin);
        assert_eq!(
            final_ack.acknowledgment_number,
            PEER_DATA_ISN.wrapping_add(late.len() as u32 + 1)
        );
        assert!(
            !adapter.states.contains_key(&hp),
            "closing FinWait2 state must be reaped after ACKing peer FIN"
        );
    }

    /// When peer FIN arrived before our FIN was ACKed (`FinWait1` with `peer_fin == true`),
    /// `begin_close` keeps retransmitting our FIN and reaps state as soon as the peer ACKs it.
    #[tokio::test]
    async fn begin_close_in_fin_wait_1_with_peer_fin_retransmits_until_acked_then_reaps() {
        tokio::time::pause();

        let (adapter_end, test_end) = tokio::io::duplex(1 << 18);
        let (mut test_rx, mut test_tx) = tokio::io::split(test_end);
        let mut adapter = Adapter::new(
            Box::new(TestTransport(adapter_end)),
            IpAddr::V6(HOST_IP),
            IpAddr::V6(PEER_IP),
        );
        let hp = handshake(&mut adapter, &mut test_rx, &mut test_tx).await;
        let local_seq = adapter.states[&hp].seq;

        // Peer sends its FIN first and we ACK it.
        test_tx
            .write_all(&peer_ipv6_pkt(
                hp,
                PEER_DATA_ISN,
                local_seq,
                TcpFlags {
                    fin: true,
                    ack: true,
                    ..Default::default()
                },
                &[],
            ))
            .await
            .unwrap();
        adapter.process_incoming().await.unwrap();
        adapter.write_buffer_flush().await.unwrap();
        let _ack_peer = read_pkt(&mut test_rx).await;
        assert!(adapter.states[&hp].peer_fin);

        // Local half-closes (FIN lost on wire), then calls `begin_close`.
        adapter.begin_shutdown_write(hp).unwrap();
        adapter.write_buffer_flush().await.unwrap();
        let fin1 = read_pkt(&mut test_rx).await;
        assert!(fin1.flags.fin);
        adapter.begin_close(hp).unwrap();
        assert!(adapter.states.contains_key(&hp));

        // RTO fires -> FIN retransmitted.
        let rto = adapter.states[&hp].rto;
        tokio::time::advance(rto + Duration::from_millis(1)).await;
        adapter.write_buffer_flush().await.unwrap();
        let fin2 = read_pkt(&mut test_rx).await;
        assert!(fin2.flags.fin);
        assert_eq!(fin2.sequence_number, fin1.sequence_number);

        // Peer ACKs our FIN (bare ACK) -> state transitions to FinWait2 and is reaped immediately.
        test_tx
            .write_all(&peer_ipv6_pkt(
                hp,
                PEER_DATA_ISN.wrapping_add(1),
                fin1.sequence_number.wrapping_add(1),
                TcpFlags {
                    ack: true,
                    ..Default::default()
                },
                &[],
            ))
            .await
            .unwrap();
        adapter.process_incoming().await.unwrap();
        adapter.write_buffer_flush().await.unwrap();
        assert!(
            !adapter.states.contains_key(&hp),
            "closing state must be reaped once our FIN is ACKed with peer_fin already true"
        );
    }

    /// Calling `begin_close` in `FinWait2` before peer FIN arrives keeps state
    /// alive under `close_timeout` (exposed via `next_deadline()`), reopens any
    /// closed receive window so the peer isn't stalled, ACKs a late peer FIN
    /// and reaps immediately, and reaps a silent peer once `close_timeout`
    /// elapses.
    #[tokio::test]
    async fn begin_close_in_fin_wait_2_acks_late_peer_fin_and_reaps_on_close_timeout() {
        tokio::time::pause();

        // Subcase A: late peer FIN arrives after `begin_close` (including reopening zero window).
        {
            let (adapter_end, test_end) = tokio::io::duplex(1 << 18);
            let (mut test_rx, mut test_tx) = tokio::io::split(test_end);
            let mut adapter = Adapter::new(
                Box::new(TestTransport(adapter_end)),
                IpAddr::V6(HOST_IP),
                IpAddr::V6(PEER_IP),
            );
            adapter.set_recv_window(1024);
            adapter.set_close_timeout(Duration::from_secs(2));
            let hp = handshake(&mut adapter, &mut test_rx, &mut test_tx).await;

            adapter.begin_shutdown_write(hp).unwrap();
            adapter.write_buffer_flush().await.unwrap();
            let fin = read_pkt(&mut test_rx).await;

            // Peer ACKs our FIN -> FinWait2, and fills our 1024-byte receive window.
            let fill = vec![0xAAu8; 1024];
            test_tx
                .write_all(&peer_ipv6_pkt(
                    hp,
                    PEER_DATA_ISN,
                    fin.sequence_number.wrapping_add(1),
                    TcpFlags {
                        psh: true,
                        ack: true,
                        ..Default::default()
                    },
                    &fill,
                ))
                .await
                .unwrap();
            adapter.process_incoming().await.unwrap();
            adapter.write_buffer_flush().await.unwrap();
            let zero_win_ack = read_pkt(&mut test_rx).await;
            assert_eq!(zero_win_ack.window_size, 0);
            assert_eq!(adapter.states[&hp].status, ConnectionStatus::FinWait2);
            assert!(!adapter.states[&hp].peer_fin);

            // Local drops stream while peer hasn't sent FIN yet.
            adapter.begin_close(hp).unwrap();
            assert!(adapter.states.contains_key(&hp));
            assert!(adapter.states[&hp].closing);
            assert!(adapter.states[&hp].read_buffer.is_empty());
            assert!(
                adapter.next_deadline().is_some(),
                "closing FinWait2 must schedule close_timeout via next_deadline"
            );

            // Flushing reopens the zero window so the peer can send its remaining bytes + FIN.
            adapter.write_buffer_flush().await.unwrap();
            let reopen_ack =
                tokio::time::timeout(Duration::from_millis(50), read_pkt(&mut test_rx))
                    .await
                    .expect("closing FinWait2 must flush window reopen ACK");
            assert!(reopen_ack.flags.ack && !reopen_ack.flags.fin);
            assert!(reopen_ack.window_size > 0);

            // Peer sends final chunk + FIN; `flush_acks` ACKs it and reaps state.
            let tail = b"tail";
            test_tx
                .write_all(&peer_ipv6_pkt(
                    hp,
                    PEER_DATA_ISN.wrapping_add(fill.len() as u32),
                    fin.sequence_number.wrapping_add(1),
                    TcpFlags {
                        psh: true,
                        fin: true,
                        ack: true,
                        ..Default::default()
                    },
                    tail,
                ))
                .await
                .unwrap();
            adapter.process_incoming().await.unwrap();
            adapter.flush_acks().await.unwrap();
            let ack_fin = tokio::time::timeout(Duration::from_millis(50), read_pkt(&mut test_rx))
                .await
                .expect("closing FinWait2 must ACK late peer FIN");
            assert!(ack_fin.flags.ack && !ack_fin.flags.fin);
            assert_eq!(
                ack_fin.acknowledgment_number,
                PEER_DATA_ISN.wrapping_add(fill.len() as u32 + tail.len() as u32 + 1)
            );
            assert!(
                !adapter.states.contains_key(&hp),
                "closing FinWait2 must be reaped after ACKing peer FIN"
            );
        }

        // Subcase B: silent peer never sends FIN -> `next_deadline` + `close_timeout` reaps state.
        {
            let (adapter_end, test_end) = tokio::io::duplex(1 << 18);
            let (mut test_rx, mut test_tx) = tokio::io::split(test_end);
            let mut adapter = Adapter::new(
                Box::new(TestTransport(adapter_end)),
                IpAddr::V6(HOST_IP),
                IpAddr::V6(PEER_IP),
            );
            adapter.set_close_timeout(Duration::from_secs(2));
            let hp = handshake(&mut adapter, &mut test_rx, &mut test_tx).await;

            adapter.begin_shutdown_write(hp).unwrap();
            adapter.write_buffer_flush().await.unwrap();
            let fin = read_pkt(&mut test_rx).await;
            test_tx
                .write_all(&peer_ipv6_pkt(
                    hp,
                    PEER_DATA_ISN,
                    fin.sequence_number.wrapping_add(1),
                    TcpFlags {
                        ack: true,
                        ..Default::default()
                    },
                    &[],
                ))
                .await
                .unwrap();
            adapter.process_incoming().await.unwrap();
            assert_eq!(adapter.states[&hp].status, ConnectionStatus::FinWait2);

            adapter.begin_close(hp).unwrap();
            let deadline = adapter
                .next_deadline()
                .expect("closing FinWait2 must report close_timeout deadline");
            assert!(deadline.saturating_duration_since(Instant::now()) <= Duration::from_secs(2));

            tokio::time::advance(Duration::from_millis(1900)).await;
            adapter.write_buffer_flush().await.unwrap();
            assert!(
                adapter.states.contains_key(&hp),
                "state must stay alive until close_timeout expires"
            );

            tokio::time::advance(Duration::from_millis(101)).await;
            adapter.write_buffer_flush().await.unwrap();
            assert!(
                !adapter.states.contains_key(&hp),
                "silent FinWait2 peer must be reaped once close_timeout elapses"
            );
        }

        // Subcase C: `FinWait2` with `peer_fin == true` and `pending_ack == true` at `begin_close`
        // queues the owed peer-FIN ACK and immediately removes state without a duplicate FIN.
        {
            let (adapter_end, test_end) = tokio::io::duplex(1 << 18);
            let (mut test_rx, mut test_tx) = tokio::io::split(test_end);
            let mut adapter = Adapter::new(
                Box::new(TestTransport(adapter_end)),
                IpAddr::V6(HOST_IP),
                IpAddr::V6(PEER_IP),
            );
            let hp = handshake(&mut adapter, &mut test_rx, &mut test_tx).await;

            adapter.begin_shutdown_write(hp).unwrap();
            adapter.write_buffer_flush().await.unwrap();
            let fin = read_pkt(&mut test_rx).await;

            test_tx
                .write_all(&peer_ipv6_pkt(
                    hp,
                    PEER_DATA_ISN,
                    fin.sequence_number.wrapping_add(1),
                    TcpFlags {
                        fin: true,
                        ack: true,
                        ..Default::default()
                    },
                    &[],
                ))
                .await
                .unwrap();
            adapter.process_incoming().await.unwrap();
            assert_eq!(adapter.states[&hp].status, ConnectionStatus::FinWait2);
            assert!(adapter.states[&hp].peer_fin);
            assert!(adapter.states[&hp].pending_ack);

            adapter.begin_close(hp).unwrap();
            assert!(
                !adapter.states.contains_key(&hp),
                "FinWait2 with peer_fin must remove state immediately on begin_close"
            );
            adapter.flush_outbox().await.unwrap();
            let ack = tokio::time::timeout(Duration::from_millis(50), read_pkt(&mut test_rx))
                .await
                .expect("FinWait2 with peer_fin + pending_ack must flush owed ACK on begin_close");
            assert!(ack.flags.ack && !ack.flags.fin);
            assert_eq!(ack.acknowledgment_number, PEER_DATA_ISN.wrapping_add(1));
        }
    }

    /// `next_deadline()` must include `closing_since + close_timeout` for a
    /// closing `FinWait1` stream so when `close_timeout < rto` the driver wakes
    /// and reaps the stream on `close_timeout` rather than waiting for RTO.
    #[tokio::test]
    async fn begin_close_in_fin_wait_1_schedules_and_reaps_at_close_timeout_before_rto() {
        tokio::time::pause();

        let (adapter_end, test_end) = tokio::io::duplex(1 << 18);
        let (mut test_rx, mut test_tx) = tokio::io::split(test_end);
        let mut adapter = Adapter::new(
            Box::new(TestTransport(adapter_end)),
            IpAddr::V6(HOST_IP),
            IpAddr::V6(PEER_IP),
        );
        adapter.set_close_timeout(Duration::from_millis(100));
        let hp = handshake(&mut adapter, &mut test_rx, &mut test_tx).await;

        adapter.begin_shutdown_write(hp).unwrap();
        adapter.write_buffer_flush().await.unwrap();
        let fin = read_pkt(&mut test_rx).await;
        assert!(fin.flags.fin);
        assert_eq!(adapter.states[&hp].status, ConnectionStatus::FinWait1);
        assert!(adapter.states[&hp].rto >= Duration::from_millis(200));

        adapter.begin_close(hp).unwrap();
        let deadline = adapter
            .next_deadline()
            .expect("closing FinWait1 must report a deadline");
        let until_deadline = deadline.saturating_duration_since(Instant::now());
        assert!(
            until_deadline <= Duration::from_millis(100),
            "closing FinWait1 deadline ({until_deadline:?}) must honor close_timeout (100ms) < RTO"
        );

        tokio::time::advance(Duration::from_millis(101)).await;
        adapter.write_buffer_flush().await.unwrap();
        assert!(
            !adapter.states.contains_key(&hp),
            "closing FinWait1 must be reaped as soon as close_timeout elapses"
        );
    }

    /// Calling `begin_shutdown_write` followed by `begin_close` while data is
    /// still unacked (so status is still `Connected` with `shutdown_write = true`)
    /// must transition into `FinWait1` once the data is ACKed instead of
    /// dropping state via `queue_fin`.
    #[tokio::test]
    async fn begin_close_after_shutdown_write_with_unacked_data_enters_fin_wait_1() {
        tokio::time::pause();

        let (adapter_end, test_end) = tokio::io::duplex(1 << 18);
        let (mut test_rx, mut test_tx) = tokio::io::split(test_end);
        let mut adapter = Adapter::new(
            Box::new(TestTransport(adapter_end)),
            IpAddr::V6(HOST_IP),
            IpAddr::V6(PEER_IP),
        );
        let hp = handshake(&mut adapter, &mut test_rx, &mut test_tx).await;

        // Send data without peer ACK yet -> `unacked` is non-empty.
        adapter.queue_send(b"request", hp).unwrap();
        adapter.write_buffer_flush().await.unwrap();
        let psh = read_pkt(&mut test_rx).await;
        assert_eq!(psh.payload, b"request");
        let data_end = psh.sequence_number.wrapping_add(psh.payload.len() as u32);

        // `shutdown().await` followed immediately by `drop(stream)` while `b"request"` is unacked.
        adapter.begin_shutdown_write(hp).unwrap();
        assert_eq!(adapter.states[&hp].status, ConnectionStatus::Connected);
        assert!(adapter.states[&hp].shutdown_write);

        adapter.begin_close(hp).unwrap();
        assert!(adapter.states.contains_key(&hp));
        assert!(adapter.states[&hp].closing);
        assert!(adapter.states[&hp].shutdown_write);

        // Peer ACKs `b"request"` -> `write_buffer_flush` must emit FIN and enter `FinWait1` (NOT remove state!).
        test_tx
            .write_all(&peer_ipv6_pkt(
                hp,
                PEER_DATA_ISN,
                data_end,
                TcpFlags {
                    ack: true,
                    ..Default::default()
                },
                &[],
            ))
            .await
            .unwrap();
        adapter.process_incoming().await.unwrap();
        adapter.write_buffer_flush().await.unwrap();
        let fin1 = tokio::time::timeout(Duration::from_millis(50), read_pkt(&mut test_rx))
            .await
            .expect("FIN must be sent once unacked data is ACKed");
        assert!(fin1.flags.fin && fin1.flags.ack);
        assert_eq!(fin1.sequence_number, data_end);
        assert!(
            adapter.states.contains_key(&hp),
            "shutdown_write + closing stream must enter FinWait1 rather than dropping state"
        );
        assert_eq!(adapter.states[&hp].status, ConnectionStatus::FinWait1);
        assert!(adapter.states[&hp].closing);

        // Simulate lost FIN: RTO expires and FIN must be retransmitted.
        let rto = adapter.states[&hp].rto;
        tokio::time::advance(rto + Duration::from_millis(1)).await;
        adapter.write_buffer_flush().await.unwrap();
        let fin_retx = tokio::time::timeout(Duration::from_millis(50), read_pkt(&mut test_rx))
            .await
            .expect("lost FIN after data drain must retransmit");
        assert!(fin_retx.flags.fin);
        assert_eq!(fin_retx.sequence_number, data_end);

        // Peer ACKs FIN and sends peer FIN -> client ACKs peer FIN and reaps state cleanly.
        test_tx
            .write_all(&peer_ipv6_pkt(
                hp,
                PEER_DATA_ISN,
                data_end.wrapping_add(1),
                TcpFlags {
                    fin: true,
                    ack: true,
                    ..Default::default()
                },
                &[],
            ))
            .await
            .unwrap();
        adapter.process_incoming().await.unwrap();
        adapter.write_buffer_flush().await.unwrap();
        let final_ack = tokio::time::timeout(Duration::from_millis(50), read_pkt(&mut test_rx))
            .await
            .expect("peer FIN must be ACKed");
        assert!(final_ack.flags.ack && !final_ack.flags.fin);
        assert_eq!(
            final_ack.acknowledgment_number,
            PEER_DATA_ISN.wrapping_add(1)
        );
        assert!(!adapter.states.contains_key(&hp));

        // Subcase B: data ACK arrives right before `begin_close` (before `write_buffer_flush`
        // runs `half_closing`), so `begin_close` itself sees empty buffers with `shutdown_write == true`
        // and must also enter `FinWait1` via `queue_half_close_fin` rather than dropping via `queue_fin`.
        {
            let (adapter_end, test_end) = tokio::io::duplex(1 << 18);
            let (mut test_rx, mut test_tx) = tokio::io::split(test_end);
            let mut adapter = Adapter::new(
                Box::new(TestTransport(adapter_end)),
                IpAddr::V6(HOST_IP),
                IpAddr::V6(PEER_IP),
            );
            let hp = handshake(&mut adapter, &mut test_rx, &mut test_tx).await;
            adapter.queue_send(b"req2", hp).unwrap();
            adapter.write_buffer_flush().await.unwrap();
            let psh = read_pkt(&mut test_rx).await;
            let data_end = psh.sequence_number.wrapping_add(psh.payload.len() as u32);

            adapter.begin_shutdown_write(hp).unwrap();
            assert_eq!(adapter.states[&hp].status, ConnectionStatus::Connected);

            // Peer ACKs `b"req2"` before `begin_close` runs, without calling `write_buffer_flush` yet.
            test_tx
                .write_all(&peer_ipv6_pkt(
                    hp,
                    PEER_DATA_ISN,
                    data_end,
                    TcpFlags {
                        ack: true,
                        ..Default::default()
                    },
                    &[],
                ))
                .await
                .unwrap();
            adapter.process_incoming().await.unwrap();
            assert!(adapter.states[&hp].unacked.is_empty());

            adapter.begin_close(hp).unwrap();
            assert!(
                adapter.states.contains_key(&hp),
                "begin_close with shutdown_write and drained buffers must enter FinWait1"
            );
            assert_eq!(adapter.states[&hp].status, ConnectionStatus::FinWait1);
            assert!(adapter.states[&hp].closing);
            adapter.flush_outbox().await.unwrap();
            let fin = tokio::time::timeout(Duration::from_millis(50), read_pkt(&mut test_rx))
                .await
                .expect("FIN must be queued by begin_close");
            assert!(fin.flags.fin && fin.flags.ack);
        }
    }

    /// `set_mss(usize::MAX)` must clamp to the IP-family TCP payload ceiling
    /// (`65495` for IPv4, `65515` for IPv6) so large writes segment cleanly
    /// without producing `InvalidInput` or tearing down the connection.
    #[tokio::test]
    async fn set_mss_clamps_to_ip_family_tcp_payload_ceiling_and_segments_large_writes() {
        // 1) IPv6: ceiling is 65535 - 20 = 65515 bytes.
        {
            let (adapter_end, test_end) = tokio::io::duplex(1 << 20);
            let (mut test_rx, mut test_tx) = tokio::io::split(test_end);
            let mut adapter = Adapter::try_new(
                Box::new(TestTransport(adapter_end)),
                IpAddr::V6(HOST_IP),
                IpAddr::V6(PEER_IP),
            )
            .unwrap();
            adapter.set_mss(usize::MAX);
            assert_eq!(adapter.mss, 65_515);
            adapter.set_send_window(256 * 1024);

            let hp = adapter.begin_connect(PEER_PORT).unwrap();
            adapter.write_buffer_flush().await.unwrap();
            let syn = read_pkt(&mut test_rx).await;
            assert_eq!(crate::packets::parse_mss(&syn.options), Some(65_515));

            // Reply with SYN-ACK advertising large window (with wscale 4) and no MSS clamp.
            let wscale_opt = crate::packets::window_scale_option(4);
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
                u16::MAX,
                &wscale_opt,
                &[],
            );
            let ip =
                crate::packets::Ipv6Packet::create(PEER_IP, HOST_IP, ProtocolNumber::Tcp, 64, &tcp);
            test_tx.write_all(&ip).await.unwrap();
            adapter.process_incoming().await.unwrap();
            let _ = adapter.poll_connects();
            adapter.write_buffer_flush().await.unwrap();
            let _hs_ack = read_pkt(&mut test_rx).await;

            // Open peer window with a scaled ACK (65535 << 4 = ~1 MiB).
            test_tx
                .write_all(&peer_ipv6_pkt(
                    hp,
                    PEER_DATA_ISN,
                    syn.sequence_number.wrapping_add(1),
                    TcpFlags {
                        ack: true,
                        ..Default::default()
                    },
                    &[],
                ))
                .await
                .unwrap();
            adapter.process_incoming().await.unwrap();

            let payload = vec![0x55u8; 70_000];
            adapter.queue_send(&payload, hp).unwrap();
            adapter
                .write_buffer_flush()
                .await
                .expect("oversized set_mss on IPv6 must clamp rather than fail");

            let seg1 = read_pkt(&mut test_rx).await;
            let seg2 = read_pkt(&mut test_rx).await;
            assert_eq!(seg1.payload.len(), 65_515);
            assert_eq!(seg2.payload.len(), 70_000 - 65_515);
        }

        // 2) IPv4: ceiling is 65535 - 20 (IPv4) - 20 (TCP) = 65495 bytes.
        {
            let host_v4 = std::net::Ipv4Addr::new(10, 0, 0, 1);
            let peer_v4 = std::net::Ipv4Addr::new(10, 0, 0, 2);
            let (adapter_end, test_end) = tokio::io::duplex(1 << 20);
            let (mut test_rx, mut test_tx) = tokio::io::split(test_end);
            let mut adapter = Adapter::try_new(
                Box::new(TestTransport(adapter_end)),
                IpAddr::V4(host_v4),
                IpAddr::V4(peer_v4),
            )
            .unwrap();
            adapter.set_mss(usize::MAX);
            assert_eq!(adapter.mss, 65_495);
            adapter.set_send_window(256 * 1024);

            async fn read_v4_tcp(rx: &mut (impl AsyncReadExt + Unpin)) -> TcpPacket {
                let mut hdr = [0u8; 20];
                rx.read_exact(&mut hdr).await.unwrap();
                let total_len = u16::from_be_bytes([hdr[2], hdr[3]]) as usize;
                let mut body = vec![0u8; total_len - 20];
                rx.read_exact(&mut body).await.unwrap();
                TcpPacket::parse(&body).unwrap()
            }

            let hp = adapter.begin_connect(PEER_PORT).unwrap();
            adapter.write_buffer_flush().await.unwrap();
            let syn = read_v4_tcp(&mut test_rx).await;
            assert_eq!(crate::packets::parse_mss(&syn.options), Some(65_495));

            let wscale_opt = crate::packets::window_scale_option(4);
            let syn_ack = TcpPacket::create(
                IpAddr::V4(peer_v4),
                IpAddr::V4(host_v4),
                PEER_PORT,
                hp,
                PEER_ISN,
                syn.sequence_number.wrapping_add(1),
                TcpFlags {
                    syn: true,
                    ack: true,
                    ..Default::default()
                },
                u16::MAX,
                &wscale_opt,
                &[],
            );
            let ip = crate::packets::Ipv4Packet::create(
                peer_v4,
                host_v4,
                ProtocolNumber::Tcp,
                64,
                &syn_ack,
            );
            test_tx.write_all(&ip).await.unwrap();
            adapter.process_incoming().await.unwrap();
            let _ = adapter.poll_connects();
            adapter.write_buffer_flush().await.unwrap();
            let _hs_ack = read_v4_tcp(&mut test_rx).await;

            let open_win = TcpPacket::create(
                IpAddr::V4(peer_v4),
                IpAddr::V4(host_v4),
                PEER_PORT,
                hp,
                PEER_DATA_ISN,
                syn.sequence_number.wrapping_add(1),
                TcpFlags {
                    ack: true,
                    ..Default::default()
                },
                u16::MAX,
                &[],
                &[],
            );
            let open_ip = crate::packets::Ipv4Packet::create(
                peer_v4,
                host_v4,
                ProtocolNumber::Tcp,
                64,
                &open_win,
            );
            test_tx.write_all(&open_ip).await.unwrap();
            adapter.process_incoming().await.unwrap();

            let payload = vec![0x33u8; 70_000];
            adapter.queue_send(&payload, hp).unwrap();
            adapter
                .write_buffer_flush()
                .await
                .expect("oversized set_mss on IPv4 must clamp rather than fail");

            let seg1 = read_v4_tcp(&mut test_rx).await;
            let seg2 = read_v4_tcp(&mut test_rx).await;
            assert_eq!(seg1.payload.len(), 65_495);
            assert_eq!(seg2.payload.len(), 70_000 - 65_495);
        }
    }

    /// Borrowed-slice `process_buffered_packets` always restores `self.read_buf`
    /// unconditionally even when a malformed IP or TCP packet triggers an error.
    #[tokio::test]
    async fn process_incoming_restores_read_buf_after_invalid_packet_error() {
        let (adapter_end, test_end) = tokio::io::duplex(1 << 16);
        let (mut test_rx, mut test_tx) = tokio::io::split(test_end);
        let mut adapter = Adapter::try_new(
            Box::new(TestTransport(adapter_end)),
            IpAddr::V6(HOST_IP),
            IpAddr::V6(PEER_IP),
        )
        .unwrap();
        let hp = handshake(&mut adapter, &mut test_rx, &mut test_tx).await;

        // Send one valid TCP segment followed immediately by a corrupt IPv6 version header in the same burst.
        let good = peer_ipv6_pkt(
            hp,
            PEER_DATA_ISN,
            adapter.states[&hp].seq,
            TcpFlags {
                psh: true,
                ack: true,
                ..Default::default()
            },
            b"before-bad",
        );
        let mut bad = vec![0u8; 40];
        bad[0] = 4 << 4; // wrong IP version on IPv6 adapter
        let mut burst = good;
        burst.extend_from_slice(&bad);
        test_tx.write_all(&burst).await.unwrap();

        let err = adapter
            .process_incoming()
            .await
            .expect_err("corrupt IP version must return InvalidData");
        assert_eq!(err.kind(), ErrorKind::InvalidData);
        assert_eq!(
            adapter.read_buf.len(),
            MAX_IP_PACKET,
            "read_buf must be restored even after error inside process_buffered_packets"
        );
        assert_eq!(adapter.uncache(64, hp).unwrap(), b"before-bad");
    }
}
