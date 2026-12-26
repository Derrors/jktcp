//! Thread-safe handle over a background-task [`crate::adapter::Adapter`].
//!
//! [`AdapterHandle`] spawns the adapter's I/O loop onto whatever async
//! executor is current (tokio on native, `wasm_bindgen_futures::spawn_local`
//! on `wasm32-unknown-unknown`) and communicates with it through tokio
//! `mpsc` channels. The resulting [`StreamHandle`] is `Send + Sync + 'static`,
//! enabling use cases that [`crate::stream::AdapterStream`] cannot support:
//!
//! - **Multiple concurrent connections** on the same adapter.
//! - Passing a stream to a `spawn` call or storing it in an `Arc<Mutex<…>>`.
//! - Storing the stream in a struct without a lifetime parameter.
//! - FFI or any context that requires `'static` bounds.
//!
//! The trade-off versus [`crate::stream::AdapterStream`] is a small channel
//! round-trip on every write, and the adapter runs in a dedicated background
//! task rather than being driven directly by the caller.
//!
//! # Background task
//!
//! [`AdapterHandle::new`] immediately spawns a task. The spawned task runs a
//! `select!` loop that races four branches:
//!
//! 1. **Incoming messages**: connect/send/pcap/close requests from callers.
//! 2. **Incoming packets**: reads and drains buffered frames from the transport.
//! 3. **Reader wake**: notified by [`StreamHandle::poll_read`] whenever a slow
//!    reader frees space in its bounded channel, immediately resuming delivery
//!    and window-update emission with no polling delay.
//! 4. **Unified deadline**: wakes at the exact earliest instant any connect,
//!    RTO/budget, zero-window persist probe, or close-drain timeout is due.
//!
//! The task exits when the last [`AdapterHandle`] is dropped or when
//! [`AdapterHandle::close`] is called.

use std::{
    collections::{HashMap, VecDeque},
    future::Future,
    net::IpAddr,
    pin::Pin,
    sync::{Arc, Mutex},
    task::Poll,
};

#[cfg(feature = "pcap")]
use std::path::PathBuf;

use tokio::{
    io::{AsyncRead, AsyncWrite},
    sync::{Notify, mpsc, oneshot},
};
use tracing::{debug, trace};

use crate::adapter::{ConnectionStatus, UdpDatagram};
use crate::time::Instant;

/// How much data `deliver` hands to a reader in one message.
const DELIVER_CHUNK: usize = 64 * 1024;

/// Messages a stream's channel will hold before `deliver` stops taking data
/// out of the adapter.
///
/// This is the middle link in the backpressure chain: a reader that stops
/// consuming fills this channel, which stops `deliver` draining
/// `read_buffer`, which shrinks the window the adapter advertises, which stops
/// the peer sending. With an unbounded channel the chain was broken at the
/// first link — `read_buffer` was always drained, so the advertised window
/// never closed and the backlog simply moved into the channel instead.
const STREAM_CHANNEL_DEPTH: usize = 4;

/// How many writes may be in flight to the driver before `poll_write` makes
/// the caller wait.
const MAX_PENDING_WRITES: usize = 64;

/// Upper bound on total in-flight bytes queued between a [`StreamHandle`] and
/// the driver (clamped further to the adapter's `send_window`).
const MAX_PENDING_WRITE_BYTES: usize = 256 * 1024;

/// A write waiting in the driver for `write_buffer` space before being
/// accepted and acknowledged to its [`StreamHandle`].
struct PendingSend {
    data: Vec<u8>,
    res: oneshot::Sender<Result<(), std::io::Error>>,
}

/// Error payload embedded inside an [`std::io::Error`] whenever an operation
/// fails because the underlying [`AdapterHandle`] background driver or
/// transport has stopped (as opposed to a per-stream TCP `RST`, per-stream
/// retransmission timeout, local stream close, or invalid caller input).
///
/// Downstream callers can inspect any [`std::io::Error`] returned by
/// [`AdapterHandle`], [`StreamHandle`], or [`UdpSocketHandle`] via
/// [`is_adapter_closed`] or
/// `err.get_ref().and_then(|e| e.downcast_ref::<AdapterClosedError>())`
/// without relying on error message string matching.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdapterClosedError {
    detail: String,
}

impl AdapterClosedError {
    /// Construct an [`AdapterClosedError`] carrying a human-readable close
    /// reason.
    pub fn new(detail: impl Into<String>) -> Self {
        Self {
            detail: detail.into(),
        }
    }

    pub(crate) fn into_io(self, kind: std::io::ErrorKind) -> std::io::Error {
        std::io::Error::new(kind, self)
    }

    /// Human-readable reason the adapter/transport closed.
    pub fn detail(&self) -> &str {
        &self.detail
    }
}

impl std::fmt::Display for AdapterClosedError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.detail.is_empty() {
            f.write_str("adapter closed")
        } else if self.detail.starts_with("adapter closed") {
            f.write_str(&self.detail)
        } else {
            write!(f, "adapter closed: {}", self.detail)
        }
    }
}

impl std::error::Error for AdapterClosedError {}

/// Returns `true` if `err` was produced because the [`AdapterHandle`] driver
/// or its underlying transport closed, rather than a per-stream error (such as
/// a TCP `RST`, connect/retransmit timeout, local stream close, or invalid
/// input).
///
/// Inspects `err.get_ref()` and walks its [`std::error::Error::source`] chain
/// for [`AdapterClosedError`].
pub fn is_adapter_closed(err: &std::io::Error) -> bool {
    let mut cur: Option<&(dyn std::error::Error + 'static)> = err
        .get_ref()
        .map(|e| e as &(dyn std::error::Error + 'static));
    while let Some(e) = cur {
        if e.downcast_ref::<AdapterClosedError>().is_some() {
            return true;
        }
        cur = e.source();
    }
    false
}

/// What a stream's reader receives.
///
/// End-of-stream and failure are explicit values rather than something
/// inferred from the channel closing. With a bounded channel, inference would
/// be unsound: a terminal condition arriving while the channel is full could
/// not be delivered, and dropping the sender instead would turn a connection
/// failure into a silent EOF.
#[derive(Debug)]
enum StreamEvent {
    Data(Vec<u8>),
    /// The peer half-closed and everything it sent has been handed over.
    Eof,
    /// This individual stream failed (peer RST, retransmission timeout, etc.).
    Failed(std::io::ErrorKind),
    /// The underlying adapter driver or transport closed.
    AdapterClosed {
        kind: std::io::ErrorKind,
        detail: String,
    },
}

type StreamRecv = mpsc::Receiver<StreamEvent>;
type StreamSend = mpsc::Sender<StreamEvent>;

/// What a caller gets back once its handshake settles: a ready-to-use
/// [`StreamHandle`]. Constructing it inside the driver guarantees that even if
/// the caller cancels `connect()` right after the reply is sent, dropping the
/// oneshot receiver drops the [`StreamHandle`] and enqueues `HandleMessage::Close`
/// cleanly in FIFO order.
type ConnectReply = oneshot::Sender<Result<StreamHandle, std::io::Error>>;

/// Why a [`UdpQueue`] stopped accepting datagrams.
#[derive(Debug, Clone)]
enum UdpCloseReason {
    /// Local port was unbound or replaced by a newer bind on the same port.
    Unbound,
    /// The underlying adapter driver or transport closed.
    AdapterClosed(String),
}

/// Bounded per-port UDP receive ring shared between the driver task and its
/// [`UdpSocketHandle`]. Drops the oldest datagram when full so a slow or paused
/// UDP consumer (e.g. RTP video) keeps the freshest packets without unbounded
/// memory growth.
#[derive(Debug)]
struct UdpQueueInner {
    buf: VecDeque<UdpDatagram>,
    close_reason: Option<UdpCloseReason>,
}

#[derive(Debug)]
struct UdpQueue {
    inner: Mutex<UdpQueueInner>,
    notify: Notify,
    cap: usize,
}

impl UdpQueue {
    fn new(cap: usize) -> Arc<Self> {
        Arc::new(Self {
            inner: Mutex::new(UdpQueueInner {
                buf: VecDeque::with_capacity(cap.min(64)),
                close_reason: None,
            }),
            notify: Notify::new(),
            cap: cap.max(1),
        })
    }

    fn push(&self, dg: UdpDatagram) {
        {
            let mut g = self.inner.lock().unwrap_or_else(|p| p.into_inner());
            if g.close_reason.is_some() {
                return;
            }
            let mut dropped = 0usize;
            while g.buf.len() >= self.cap {
                g.buf.pop_front();
                dropped += 1;
            }
            if dropped > 0 {
                debug!(
                    "udp handle queue full on local port {}, dropped {dropped} oldest datagram(s)",
                    dg.destination_port
                );
            }
            g.buf.push_back(dg);
        }
        self.notify.notify_one();
    }

    fn close(&self) {
        {
            let mut g = self.inner.lock().unwrap_or_else(|p| p.into_inner());
            g.close_reason.get_or_insert(UdpCloseReason::Unbound);
        }
        self.notify.notify_waiters();
    }

    fn close_adapter(&self, detail: impl Into<String>) {
        {
            let mut g = self.inner.lock().unwrap_or_else(|p| p.into_inner());
            g.close_reason
                .get_or_insert_with(|| UdpCloseReason::AdapterClosed(detail.into()));
        }
        self.notify.notify_waiters();
    }

    async fn recv(&self) -> Result<UdpDatagram, std::io::Error> {
        loop {
            let notified = self.notify.notified();
            tokio::pin!(notified);
            // Register the waiter before inspecting `inner` so a `notify_one`
            // or `notify_waiters` firing between unlock and `.await` is never lost.
            notified.as_mut().enable();
            {
                let mut g = self.inner.lock().unwrap_or_else(|p| p.into_inner());
                if let Some(dg) = g.buf.pop_front() {
                    return Ok(dg);
                }
                if let Some(reason) = &g.close_reason {
                    return Err(match reason {
                        UdpCloseReason::Unbound => {
                            std::io::Error::new(std::io::ErrorKind::BrokenPipe, "udp socket closed")
                        }
                        UdpCloseReason::AdapterClosed(detail) => {
                            AdapterClosedError::new(detail.clone())
                                .into_io(std::io::ErrorKind::BrokenPipe)
                        }
                    });
                }
            }
            notified.await;
        }
    }
}

enum HandleMessage {
    /// Returns the host port
    ConnectToPort {
        target: u16,
        res: ConnectReply,
    },
    Close {
        host_port: u16,
    },
    ShutdownWrite {
        host_port: u16,
        res: oneshot::Sender<Result<(), std::io::Error>>,
    },
    Send {
        host_port: u16,
        data: Vec<u8>,
        res: oneshot::Sender<Result<(), std::io::Error>>,
    },
    BindUdp {
        port: u16,
        res: oneshot::Sender<Result<(u16, Arc<UdpQueue>), std::io::Error>>,
    },
    UnbindUdp {
        port: u16,
    },
    SendUdp {
        source_port: u16,
        destination_port: u16,
        data: Vec<u8>,
        res: oneshot::Sender<Result<(), std::io::Error>>,
    },
    #[cfg(feature = "pcap")]
    Pcap {
        path: PathBuf,
        res: oneshot::Sender<Result<(), std::io::Error>>,
    },
    Die {
        done: oneshot::Sender<Result<(), std::io::Error>>,
    },
}

/// Hand newly received bytes to each connection's reader, and retire the read
/// side of ones that have ended, telling the reader why.
///
/// Never calls `adapter.begin_close`: a stream's close always arrives as
/// `HandleMessage::Close` on the driver's command channel, strictly ordered
/// after every `HandleMessage::Send` the stream already queued. Calling
/// `begin_close` early when `tx.is_closed()` would race with `write_all` +
/// immediate `drop(stream)` and silently discard already-accepted writes.
///
/// Returns true if the driver must wake when a reader drains its channel:
/// either a terminal event could not be handed over, or a reader's channel was
/// full while the adapter still held data for it.
fn deliver(adapter: &mut crate::adapter::Adapter, handles: &mut HashMap<u16, StreamSend>) -> bool {
    let mut blocked = false;
    let mut retire_read_only = Vec::new();
    for (&hp, tx) in handles.iter() {
        if tx.is_closed() {
            retire_read_only.push(hp);
            continue;
        }
        // Hand over only what the channel will take. Whatever is left stays in
        // the adapter's receive buffer deliberately: holding it there is what
        // shrinks the window we advertise and slows the peer down.
        while tx.capacity() > 0 {
            match adapter.uncache(DELIVER_CHUNK, hp) {
                Ok(buf) if buf.is_empty() => break,
                Ok(buf) => {
                    if tx.try_send(StreamEvent::Data(buf)).is_err() {
                        retire_read_only.push(hp);
                        break;
                    }
                }
                Err(_) => {
                    retire_read_only.push(hp);
                    break;
                }
            }
        }
        if adapter.has_buffered(hp) {
            blocked = true;
        }
    }
    for hp in retire_read_only {
        handles.remove(&hp);
    }

    // Terminal conditions travel as values, so a failure can never be
    // mistaken for an EOF. If the channel is momentarily full the handle stays
    // put and is retried as soon as `reader_wake` fires.
    let mut retire_terminal = Vec::new();
    for (&hp, tx) in handles.iter() {
        let terminal = match adapter.get_status(hp) {
            Ok(ConnectionStatus::Error(kind)) => Some(StreamEvent::Failed(kind)),
            Err(_) => Some(StreamEvent::Failed(std::io::ErrorKind::NotConnected)),
            Ok(_) if adapter.read_exhausted(hp) => {
                trace!("clean EOF on hp={hp}");
                Some(StreamEvent::Eof)
            }
            Ok(_) => None,
        };
        let Some(event) = terminal else { continue };
        match tx.try_send(event) {
            // Keep adapter state alive on `Eof` (TCP half-close / CLOSE_WAIT:
            // the local writer may still have unsent or unacked data!), on
            // `Failed` (so concurrent writes see the real error kind rather
            // than `NotConnected`), and on `Closed` (so any queued `Send`
            // ahead of `HandleMessage::Close` still drains in FIFO order).
            Ok(()) | Err(mpsc::error::TrySendError::Closed(_)) => retire_terminal.push(hp),
            Err(mpsc::error::TrySendError::Full(_)) => blocked = true,
        }
    }
    for hp in retire_terminal {
        handles.remove(&hp);
    }
    blocked
}

/// Move waiting writes into `adapter.write_buffer` whenever space is available
/// (bounded by `send_window`), and finalize any deferred closes once their
/// queued writes have been drained or timed out.
///
/// Returns `true` if any state progressed.
fn drain_pending_sends(
    adapter: &mut crate::adapter::Adapter,
    pending_sends: &mut HashMap<u16, VecDeque<PendingSend>>,
    deferred_closes: &mut HashMap<u16, Instant>,
) -> bool {
    let mut progressed = false;
    let ports: Vec<u16> = pending_sends.keys().copied().collect();
    for hp in ports {
        let Some(queue) = pending_sends.get_mut(&hp) else {
            continue;
        };
        while queue.front().is_some() {
            match adapter.write_buffer_can_accept(hp) {
                Ok(true) => {
                    let ps = queue.pop_front().unwrap();
                    let r = adapter.queue_send(&ps.data, hp);
                    let _ = ps.res.send(r);
                    progressed = true;
                }
                Ok(false) => break,
                Err(e) => {
                    let ps = queue.pop_front().unwrap();
                    let _ = ps.res.send(Err(e));
                    progressed = true;
                }
            }
        }
        if queue.is_empty() {
            pending_sends.remove(&hp);
        }
    }

    let close_timeout = adapter.close_timeout();
    let closing_ports: Vec<u16> = deferred_closes.keys().copied().collect();
    for hp in closing_ports {
        let queue_empty = pending_sends.get(&hp).is_none_or(|q| q.is_empty());
        if queue_empty {
            deferred_closes.remove(&hp);
            let _ = adapter.begin_close(hp);
            progressed = true;
        } else if deferred_closes
            .get(&hp)
            .is_some_and(|since| since.elapsed() >= close_timeout)
        {
            deferred_closes.remove(&hp);
            if let Some(mut q) = pending_sends.remove(&hp) {
                for ps in q.drain(..) {
                    let _ = ps.res.send(Err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "close timed out waiting for send window",
                    )));
                }
            }
            adapter.drop_state(hp);
            progressed = true;
        }
    }

    progressed
}

/// Notify every live reader, pending connect, pending write, and bound UDP
/// socket that the driver is terminating because of `err`.
fn fail_all(
    err: &std::io::Error,
    handles: &mut HashMap<u16, StreamSend>,
    awaiting_connect: &mut HashMap<u16, ConnectReply>,
    pending_sends: &mut HashMap<u16, VecDeque<PendingSend>>,
    udp_handles: &mut HashMap<u16, Arc<UdpQueue>>,
) {
    let detail = err
        .get_ref()
        .and_then(|e| e.downcast_ref::<AdapterClosedError>())
        .map(|e| e.detail().to_owned())
        .unwrap_or_else(|| err.to_string());
    for (_, tx) in handles.drain() {
        // Best effort: if the channel is full, dropping `tx` still surfaces
        // `AdapterClosedError` (`BrokenPipe`) because `rx.close()` already ran
        // and `StreamHandle::eof` is false (fail-closed).
        let _ = tx.try_send(StreamEvent::AdapterClosed {
            kind: err.kind(),
            detail: detail.clone(),
        });
    }
    for (_, res) in awaiting_connect.drain() {
        let _ = res.send(Err(
            AdapterClosedError::new(detail.clone()).into_io(err.kind())
        ));
    }
    for (_, mut q) in pending_sends.drain() {
        for ps in q.drain(..) {
            let _ = ps.res.send(Err(
                AdapterClosedError::new(detail.clone()).into_io(err.kind())
            ));
        }
    }
    for (_, q) in udp_handles.drain() {
        q.close_adapter(detail.clone());
    }
}

/// A cloneable, thread-safe handle to a background [`crate::adapter::Adapter`] task.
///
/// Constructed via [`crate::adapter::Adapter::to_async_handle`]. Cheap to clone.
/// Each clone shares the same channel sender to the background task.
///
/// Drop all clones (or call [`AdapterHandle::close`]) to shut down the background task.
#[derive(Debug, Clone)]
pub struct AdapterHandle {
    sender: mpsc::UnboundedSender<HandleMessage>,
    host_ip: IpAddr,
    peer_ip: IpAddr,
}

impl AdapterHandle {
    pub fn new(mut adapter: crate::adapter::Adapter) -> Self {
        let host_ip = adapter.host_ip();
        let peer_ip = adapter.peer_ip();
        let send_window = adapter.send_window();
        let driver_wake = Arc::new(Notify::new());
        let (tx, mut rx) = mpsc::unbounded_channel::<HandleMessage>();
        // Weak sender so holding it inside the driver never keeps `rx` alive
        // after all `AdapterHandle` and `StreamHandle` values are dropped.
        let weak_tx = tx.downgrade();
        crate::spawn(async move {
            let mut handles: HashMap<u16, StreamSend> = HashMap::new();
            let mut udp_handles: HashMap<u16, Arc<UdpQueue>> = HashMap::new();
            let mut awaiting_connect: HashMap<u16, ConnectReply> = HashMap::new();
            let mut pending_sends: HashMap<u16, VecDeque<PendingSend>> = HashMap::new();
            let mut deferred_closes: HashMap<u16, Instant> = HashMap::new();

            'driver: loop {
                // Drop any connect attempts whose callers cancelled their future
                // so we stop retransmitting SYNs immediately.
                let abandoned: Vec<u16> = awaiting_connect
                    .iter()
                    .filter(|(_, res)| res.is_closed())
                    .map(|(&hp, _)| hp)
                    .collect();
                for hp in abandoned {
                    awaiting_connect.remove(&hp);
                    let _ = adapter.begin_close(hp);
                }

                // Hand finished handshakes back to their callers.
                for outcome in adapter.poll_connects() {
                    let Some(res) = awaiting_connect.remove(&outcome.host_port) else {
                        continue;
                    };
                    match outcome.result {
                        Ok(()) => {
                            if let Some(send_channel) = weak_tx.upgrade() {
                                let (ptx, prx) = mpsc::channel(STREAM_CHANNEL_DEPTH);
                                let stream = StreamHandle {
                                    host_port: outcome.host_port,
                                    recv_channel: Mutex::new(prx),
                                    send_channel,
                                    reader_wake: Arc::clone(&driver_wake),
                                    eof: false,
                                    closed: false,
                                    write_shutdown: false,
                                    shutdown_done: false,
                                    shutdown_rx: None,
                                    read_buffer: Vec::new(),
                                    read_cursor: 0,
                                    pending_writes: VecDeque::new(),
                                    pending_write_bytes: 0,
                                    max_pending_write_bytes: send_window
                                        .clamp(1, MAX_PENDING_WRITE_BYTES),
                                };
                                match res.send(Ok(stream)) {
                                    Ok(()) => {
                                        handles.insert(outcome.host_port, ptx);
                                    }
                                    Err(returned) => {
                                        if let Ok(mut s) = returned {
                                            s.closed = true;
                                        }
                                        trace!(
                                            "connect on hp={} abandoned by caller",
                                            outcome.host_port
                                        );
                                        let _ = adapter.begin_close(outcome.host_port);
                                    }
                                }
                            } else {
                                let _ = adapter.begin_close(outcome.host_port);
                            }
                        }
                        Err(e) => {
                            res.send(Err(e)).ok();
                        }
                    }
                }

                // Deliver received data BEFORE flushing ACKs/PSH so our
                // advertised window already reflects drained space and any
                // reopened window is piggybacked or flushed inside
                // `write_buffer_flush`.
                let deliver_blocked = deliver(&mut adapter, &mut handles);

                // Admit waiting writes up to `send_window`, flush outgoing data
                // (piggybacking owed ACKs and reopened windows), retransmissions,
                // probes, FINs, and any remaining ACKs in one transport flush.
                // If flushing freed `write_buffer` space, admit the next waiting
                // writes right away.
                drain_pending_sends(&mut adapter, &mut pending_sends, &mut deferred_closes);
                let mut flush_err = None;
                loop {
                    if let Err(e) = adapter.write_buffer_flush().await {
                        flush_err = Some(e);
                        break;
                    }
                    if !drain_pending_sends(&mut adapter, &mut pending_sends, &mut deferred_closes)
                    {
                        break;
                    }
                }
                if let Some(e) = flush_err {
                    rx.close();
                    fail_all(
                        &e,
                        &mut handles,
                        &mut awaiting_connect,
                        &mut pending_sends,
                        &mut udp_handles,
                    );
                    break;
                }

                let close_timeout = adapter.close_timeout();
                let mut deadline = adapter.next_deadline();
                for &since in deferred_closes.values() {
                    let d = since + close_timeout;
                    deadline = Some(match deadline {
                        Some(cur) => cur.min(d),
                        None => d,
                    });
                }

                tokio::select! {
                    msg = rx.recv() => {
                        match msg {
                            Some(first) => {
                                // Drain a bounded batch of already-queued control/send
                                // messages so rapid small writes coalesce into one
                                // `write_buffer_flush()` call.
                                const MAX_MSG_BATCH: usize = 64;
                                let mut next = Some(first);
                                let mut processed = 0usize;
                                while let Some(m) = next {
                                    processed += 1;
                                    let stop_batch = match m {
                                        HandleMessage::ConnectToPort { target, res } => {
                                            match adapter.begin_connect(target) {
                                                Ok(hp) => { awaiting_connect.insert(hp, res); }
                                                Err(e) => { res.send(Err(e)).ok(); }
                                            }
                                            false
                                        }
                                        HandleMessage::Close { host_port } => {
                                            handles.remove(&host_port);
                                            if pending_sends
                                                .get(&host_port)
                                                .is_none_or(|q| q.is_empty())
                                            {
                                                let _ = adapter.begin_close(host_port);
                                            } else {
                                                deferred_closes
                                                    .entry(host_port)
                                                    .or_insert_with(Instant::now);
                                            }
                                            false
                                        }
                                        HandleMessage::ShutdownWrite { host_port, res } => {
                                            // Do NOT remove from `handles`: the read half stays open
                                            // across `FinWait1` / `FinWait2` until the peer sends its
                                            // FIN or `StreamHandle` is dropped (`HandleMessage::Close`).
                                            let r = adapter.begin_shutdown_write(host_port);
                                            let _ = res.send(r);
                                            true
                                        }
                                        HandleMessage::Send {
                                            host_port,
                                            data,
                                            res,
                                        } => {
                                            if deferred_closes.contains_key(&host_port) {
                                                let _ = res.send(Err(std::io::Error::new(
                                                    std::io::ErrorKind::BrokenPipe,
                                                    "connection is closing",
                                                )));
                                            } else {
                                                pending_sends
                                                    .entry(host_port)
                                                    .or_default()
                                                    .push_back(PendingSend { data, res });
                                            }
                                            false
                                        }
                                        HandleMessage::BindUdp { port, res } => {
                                            match adapter.bind_udp(port) {
                                                Ok(bound) => {
                                                    let queue =
                                                        UdpQueue::new(crate::adapter::MAX_UDP_QUEUE);
                                                    if let Some(prev) = udp_handles
                                                        .insert(bound, Arc::clone(&queue))
                                                    {
                                                        prev.close();
                                                    }
                                                    res.send(Ok((bound, queue))).ok();
                                                }
                                                Err(e) => {
                                                    res.send(Err(e)).ok();
                                                }
                                            }
                                            false
                                        }
                                        HandleMessage::UnbindUdp { port } => {
                                            if let Some(q) = udp_handles.remove(&port) {
                                                q.close();
                                            }
                                            adapter.unbind_udp(port);
                                            false
                                        }
                                        HandleMessage::SendUdp {
                                            source_port,
                                            destination_port,
                                            data,
                                            res,
                                        } => match adapter.build_udp_packet(
                                            source_port,
                                            destination_port,
                                            &data,
                                        ) {
                                            Ok(ip) => match adapter.send_raw_packet(&ip).await {
                                                Ok(()) => {
                                                    res.send(Ok(())).ok();
                                                    true
                                                }
                                                Err(e) => {
                                                    rx.close();
                                                    let _ = res.send(Err(
                                                        AdapterClosedError::new(e.to_string())
                                                            .into_io(e.kind()),
                                                    ));
                                                    fail_all(
                                                        &e,
                                                        &mut handles,
                                                        &mut awaiting_connect,
                                                        &mut pending_sends,
                                                        &mut udp_handles,
                                                    );
                                                    break 'driver;
                                                }
                                            },
                                            Err(e) => {
                                                // Caller-input error (e.g. oversized datagram or
                                                // mismatched IP families): return only to this
                                                // caller without tearing down the transport.
                                                res.send(Err(e)).ok();
                                                false
                                            }
                                        },
                                        #[cfg(feature = "pcap")]
                                        HandleMessage::Pcap { path, res } => {
                                            res.send(adapter.pcap(path).await).ok();
                                            true
                                        }
                                        HandleMessage::Die { done } => {
                                            rx.close();
                                            let err = AdapterClosedError::new("adapter closed")
                                                .into_io(std::io::ErrorKind::BrokenPipe);
                                            fail_all(
                                                &err,
                                                &mut handles,
                                                &mut awaiting_connect,
                                                &mut pending_sends,
                                                &mut udp_handles,
                                            );
                                            let r = adapter.shutdown().await;
                                            let _ = done.send(r);
                                            break 'driver;
                                        }
                                    };
                                    if stop_batch || processed >= MAX_MSG_BATCH {
                                        break;
                                    }
                                    next = rx.try_recv().ok();
                                }
                            }
                            None => {
                                let err = AdapterClosedError::new("adapter closed")
                                    .into_io(std::io::ErrorKind::BrokenPipe);
                                fail_all(
                                    &err,
                                    &mut handles,
                                    &mut awaiting_connect,
                                    &mut pending_sends,
                                    &mut udp_handles,
                                );
                                let _ = adapter.shutdown().await;
                                break;
                            }
                        }
                    }

                    r = adapter.process_incoming() => {
                        if let Err(e) = r {
                            rx.close();
                            fail_all(
                                &e,
                                &mut handles,
                                &mut awaiting_connect,
                                &mut pending_sends,
                                &mut udp_handles,
                            );
                            break;
                        }

                        if !udp_handles.is_empty() {
                            for dg in adapter.udp_drain() {
                                if let Some(q) = udp_handles.get(&dg.destination_port) {
                                    q.push(dg);
                                }
                            }
                        }
                    }

                    _ = driver_wake.notified(), if deliver_blocked => {}

                    _ = async {
                        match deadline {
                            Some(d) => crate::time::sleep_until(d).await,
                            None => std::future::pending().await,
                        }
                    }, if deadline.is_some() => {}
                }
            }
        });

        Self {
            sender: tx,
            host_ip,
            peer_ip,
        }
    }

    /// The local (host) IP of the tunnel — use this as the RTP `receiverIP`.
    pub fn host_ip(&self) -> IpAddr {
        self.host_ip
    }

    /// The remote (device) IP of the tunnel.
    pub fn peer_ip(&self) -> IpAddr {
        self.peer_ip
    }

    /// Returns `true` once the background adapter driver has stopped (due to
    /// [`AdapterHandle::close`], transport EOF/error, or task exit).
    pub fn is_closed(&self) -> bool {
        self.sender.is_closed()
    }

    /// Bind a local UDP port for connectionless send/receive. Pass 0 to let
    /// the stack choose a free port (returned in [`UdpSocketHandle::local_port`]).
    pub async fn bind_udp(&self, port: u16) -> Result<UdpSocketHandle, std::io::Error> {
        let (res_tx, res_rx) = oneshot::channel();
        if self
            .sender
            .send(HandleMessage::BindUdp { port, res: res_tx })
            .is_err()
        {
            return Err(AdapterClosedError::new("adapter closed")
                .into_io(std::io::ErrorKind::NetworkUnreachable));
        }
        match res_rx.await {
            Ok(Ok((local_port, recv_queue))) => Ok(UdpSocketHandle {
                local_port,
                recv_queue,
                send_channel: self.sender.clone(),
            }),
            Ok(Err(e)) => Err(e),
            Err(_) => {
                Err(AdapterClosedError::new("adapter closed")
                    .into_io(std::io::ErrorKind::BrokenPipe))
            }
        }
    }

    pub async fn connect(&mut self, port: u16) -> Result<StreamHandle, std::io::Error> {
        let (res_tx, res_rx) = oneshot::channel();
        if self
            .sender
            .send(HandleMessage::ConnectToPort {
                target: port,
                res: res_tx,
            })
            .is_err()
        {
            return Err(AdapterClosedError::new("adapter closed")
                .into_io(std::io::ErrorKind::NetworkUnreachable));
        }

        // No timeout here on purpose. The adapter owns the connect deadline
        // (`Adapter::set_connect_timeout`, 10s by default) and always answers
        // — with `TimedOut` if the peer never does. A second, shorter deadline
        // at this layer used to fire at 8s while the handshake was still in
        // flight, so a SYN-ACK arriving at 9s established a connection that no
        // `StreamHandle` owned and nothing ever closed.
        match res_rx.await {
            Ok(r) => r,
            Err(_) => {
                Err(AdapterClosedError::new("adapter closed")
                    .into_io(std::io::ErrorKind::BrokenPipe))
            }
        }
    }

    #[cfg(feature = "pcap")]
    pub async fn pcap(&mut self, path: impl Into<PathBuf>) -> Result<(), std::io::Error> {
        let (res_tx, res_rx) = oneshot::channel();
        let path: PathBuf = path.into();

        if self
            .sender
            .send(HandleMessage::Pcap { path, res: res_tx })
            .is_err()
        {
            return Err(AdapterClosedError::new("adapter closed")
                .into_io(std::io::ErrorKind::NetworkUnreachable));
        }

        match res_rx.await {
            Ok(r) => r,
            Err(_) => {
                Err(AdapterClosedError::new("adapter closed")
                    .into_io(std::io::ErrorKind::BrokenPipe))
            }
        }
    }

    pub async fn close(&mut self) -> Result<(), std::io::Error> {
        let (done_tx, done_rx) = oneshot::channel();
        if self
            .sender
            .send(HandleMessage::Die { done: done_tx })
            .is_err()
        {
            return Err(AdapterClosedError::new("adapter closed")
                .into_io(std::io::ErrorKind::NetworkUnreachable));
        }
        match done_rx.await {
            Ok(r) => r,
            Err(_) => {
                Err(AdapterClosedError::new("adapter closed")
                    .into_io(std::io::ErrorKind::BrokenPipe))
            }
        }
    }
}

/// A `Send + Sync + 'static` stream produced by [`AdapterHandle::connect`].
///
/// Implements [`tokio::io::AsyncRead`] and [`tokio::io::AsyncWrite`], so it can
/// be used anywhere a Tokio I/O stream is expected.
///
/// Dropping this handle automatically sends a `Close` message to the background
/// task, which drains queued data and sends a TCP FIN.
#[derive(Debug)]
pub struct StreamHandle {
    host_port: u16,
    // Mutex only exists to satisfy the `Sync` bound on `ReadWrite`; this is the
    // sole owner of the receiver, so it should never actually contend.
    recv_channel: Mutex<StreamRecv>,
    send_channel: mpsc::UnboundedSender<HandleMessage>,
    reader_wake: Arc<Notify>,
    /// Set once an explicit [`StreamEvent::Eof`] has been observed. If the
    /// channel closes while this is still `false` (driver died, panicked, or
    /// transport errored while the channel was full), `poll_read` fails closed
    /// with `BrokenPipe` instead of presenting an error as clean EOF.
    eof: bool,
    /// Guard against sending `HandleMessage::Close` twice (e.g., explicit
    /// `close()` followed by `Drop`), which could accidentally close a later
    /// connection that reused `host_port`.
    closed: bool,
    /// Set once `poll_shutdown` initiates a write-half close (`FIN_WAIT_1`/`2`);
    /// subsequent writes fail with `BrokenPipe` while reads remain open.
    write_shutdown: bool,
    /// Set once `poll_shutdown` completes successfully so repeat calls are idempotent.
    shutdown_done: bool,
    /// In-flight acknowledgement from the driver for `HandleMessage::ShutdownWrite`.
    shutdown_rx: Option<oneshot::Receiver<Result<(), std::io::Error>>>,

    read_buffer: Vec<u8>,
    /// Next unread byte offset within `read_buffer` (`<= read_buffer.len()`).
    /// Eliminates O(N) `Vec::drain(..n)` shifts on small `poll_read` calls;
    /// reset to 0 and cleared as soon as the buffered chunk is consumed.
    read_cursor: usize,
    pending_writes: VecDeque<(usize, oneshot::Receiver<Result<(), std::io::Error>>)>,
    pending_write_bytes: usize,
    max_pending_write_bytes: usize,
}

impl StreamHandle {
    pub fn close(&mut self) {
        if !self.closed {
            self.closed = true;
            let _ = self.send_channel.send(HandleMessage::Close {
                host_port: self.host_port,
            });
        }
    }

    /// Reap completed write acknowledgements in FIFO order and register `cx` on
    /// the front pending write if any remain.
    fn reap_pending_writes(
        &mut self,
        cx: &mut std::task::Context<'_>,
    ) -> Result<(), std::io::Error> {
        while let Some((_, rx)) = self.pending_writes.front_mut() {
            match Pin::new(rx).poll(cx) {
                Poll::Ready(Ok(Ok(()))) => {
                    let (len, _) = self.pending_writes.pop_front().unwrap();
                    self.pending_write_bytes = self.pending_write_bytes.saturating_sub(len);
                }
                Poll::Ready(Ok(Err(e))) => {
                    let (len, _) = self.pending_writes.pop_front().unwrap();
                    self.pending_write_bytes = self.pending_write_bytes.saturating_sub(len);
                    return Err(e);
                }
                Poll::Ready(Err(_canceled)) => {
                    let (len, _) = self.pending_writes.pop_front().unwrap();
                    self.pending_write_bytes = self.pending_write_bytes.saturating_sub(len);
                    return Err(AdapterClosedError::new("adapter closed")
                        .into_io(std::io::ErrorKind::BrokenPipe));
                }
                Poll::Pending => break,
            }
        }
        Ok(())
    }
}

impl AsyncRead for StreamHandle {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }

        // 1) Serve from cached chunk in O(1) via cursor (no `Vec::drain` memmove).
        if self.read_cursor < self.read_buffer.len() {
            let avail = self.read_buffer.len() - self.read_cursor;
            let n = buf.remaining().min(avail);
            buf.put_slice(&self.read_buffer[self.read_cursor..self.read_cursor + n]);
            self.read_cursor += n;
            if self.read_cursor == self.read_buffer.len() {
                self.read_buffer = Vec::new();
                self.read_cursor = 0;
            }
            return Poll::Ready(Ok(()));
        }

        if self.eof {
            return Poll::Ready(Ok(()));
        }

        // 2) Poll the channel directly; this registers the waker on Empty.
        let mut lock = self
            .recv_channel
            .lock()
            .expect("somehow the mutex was poisoned");
        let mut pending_chunk: Option<(Vec<u8>, usize)> = None;
        let mut woke_driver = false;
        let mut saw_eof = false;
        let res = match lock.poll_recv(cx) {
            Poll::Pending => Poll::Pending,

            // Fail-closed: only a stream that already observed `StreamEvent::Eof`
            // may return clean EOF when the channel closes. Distinguish local
            // stream close (`self.closed`), driver/transport exit
            // (`send_channel.is_closed()`), and unexpected per-stream drop.
            Poll::Ready(None) => {
                if self.closed {
                    Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::BrokenPipe,
                        "stream closed",
                    )))
                } else if self.send_channel.is_closed() {
                    Poll::Ready(Err(AdapterClosedError::new("adapter closed")
                        .into_io(std::io::ErrorKind::BrokenPipe)))
                } else {
                    Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::BrokenPipe,
                        "connection closed unexpectedly",
                    )))
                }
            }

            // Got a chunk: copy what fits; move the owned chunk directly into
            // `read_buffer` at cursor `n` (zero extra allocation / tail copy);
            // wake the driver so any stalled `deliver()` / zero-window reopen
            // runs immediately.
            Poll::Ready(Some(StreamEvent::Data(data))) => {
                let n = buf.remaining().min(data.len());
                buf.put_slice(&data[..n]);
                if n < data.len() {
                    pending_chunk = Some((data, n));
                }
                woke_driver = true;
                Poll::Ready(Ok(()))
            }

            // Tokio spells end-of-stream as a successful read of zero bytes.
            Poll::Ready(Some(StreamEvent::Eof)) => {
                saw_eof = true;
                Poll::Ready(Ok(()))
            }

            Poll::Ready(Some(StreamEvent::Failed(kind))) => {
                Poll::Ready(Err(std::io::Error::from(kind)))
            }

            Poll::Ready(Some(StreamEvent::AdapterClosed { kind, detail })) => {
                Poll::Ready(Err(AdapterClosedError::new(detail).into_io(kind)))
            }
        };
        std::mem::drop(lock);
        if saw_eof {
            self.eof = true;
        }
        if woke_driver {
            self.reader_wake.notify_one();
        }
        if let Some((chunk, cursor)) = pending_chunk {
            self.read_buffer = chunk;
            self.read_cursor = cursor;
        }
        res
    }
}

impl AsyncWrite for StreamHandle {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<Result<usize, std::io::Error>> {
        trace!("poll psh {}", buf.len());

        if let Err(e) = self.reap_pending_writes(cx) {
            return Poll::Ready(Err(e));
        }

        if self.closed || self.write_shutdown {
            return Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                if self.closed {
                    "stream closed"
                } else {
                    "stream write half shut down"
                },
            )));
        }

        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }

        // Apply backpressure once either the in-flight count or byte budget is
        // full. `reap_pending_writes` above already registered `cx` on the
        // front oneshot whenever `pending_writes` is non-empty.
        if !self.pending_writes.is_empty()
            && (self.pending_writes.len() >= MAX_PENDING_WRITES
                || self.pending_write_bytes >= self.max_pending_write_bytes)
        {
            return Poll::Pending;
        }

        // Cap each individual chunk to the remaining in-flight byte budget so
        // even a single huge `write_all(&multi_mb_slice)` cannot bypass write
        // backpressure and blow up `write_buffer`.
        let budget = self
            .max_pending_write_bytes
            .saturating_sub(self.pending_write_bytes)
            .max(1);
        let n = buf.len().min(budget);

        let (tx, rx) = oneshot::channel();
        self.send_channel
            .send(HandleMessage::Send {
                host_port: self.host_port,
                data: buf[..n].to_vec(),
                res: tx,
            })
            .map_err(|_| {
                AdapterClosedError::new("adapter closed").into_io(std::io::ErrorKind::BrokenPipe)
            })?;
        self.pending_writes.push_back((n, rx));
        self.pending_write_bytes += n;
        Poll::Ready(Ok(n))
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> Poll<Result<(), std::io::Error>> {
        if let Err(e) = self.reap_pending_writes(cx) {
            return Poll::Ready(Err(e));
        }
        if self.pending_writes.is_empty() {
            Poll::Ready(Ok(()))
        } else {
            Poll::Pending
        }
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), std::io::Error>> {
        if let Err(e) = self.reap_pending_writes(cx) {
            return Poll::Ready(Err(e));
        }
        if !self.pending_writes.is_empty() {
            return Poll::Pending;
        }
        if self.shutdown_done {
            return Poll::Ready(Ok(()));
        }
        if self.closed {
            return Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "stream closed",
            )));
        }
        if self.shutdown_rx.is_none() {
            self.write_shutdown = true;
            let (tx, rx) = oneshot::channel();
            if self
                .send_channel
                .send(HandleMessage::ShutdownWrite {
                    host_port: self.host_port,
                    res: tx,
                })
                .is_err()
            {
                return Poll::Ready(Err(AdapterClosedError::new("adapter closed")
                    .into_io(std::io::ErrorKind::BrokenPipe)));
            }
            self.shutdown_rx = Some(rx);
        }
        let rx = self.shutdown_rx.as_mut().unwrap();
        match Pin::new(rx).poll(cx) {
            Poll::Ready(Ok(res)) => {
                self.shutdown_rx = None;
                if res.is_ok() {
                    self.shutdown_done = true;
                }
                Poll::Ready(res)
            }
            Poll::Ready(Err(_canceled)) => {
                self.shutdown_rx = None;
                Poll::Ready(Err(AdapterClosedError::new("adapter closed")
                    .into_io(std::io::ErrorKind::BrokenPipe)))
            }
            Poll::Pending => Poll::Pending,
        }
    }
}

impl Drop for StreamHandle {
    fn drop(&mut self) {
        self.close();
    }
}

/// A bound UDP port on the userspace stack. Connectionless: [`UdpSocketHandle::recv`] yields
/// whole datagrams and [`UdpSocketHandle::send_to`] sends to a peer port. Dropping it unbinds
/// the port.
#[derive(Debug)]
pub struct UdpSocketHandle {
    local_port: u16,
    recv_queue: Arc<UdpQueue>,
    send_channel: mpsc::UnboundedSender<HandleMessage>,
}

impl UdpSocketHandle {
    /// The local port datagrams are received on (and the source port of sends).
    pub fn local_port(&self) -> u16 {
        self.local_port
    }

    /// Await the next inbound datagram. Returns `BrokenPipe` if the stack closed.
    pub async fn recv(&self) -> Result<UdpDatagram, std::io::Error> {
        self.recv_queue.recv().await
    }

    /// Send a datagram from `local_port` to the peer's `destination_port`.
    pub async fn send_to(
        &self,
        destination_port: u16,
        data: Vec<u8>,
    ) -> Result<(), std::io::Error> {
        let (res_tx, res_rx) = oneshot::channel();
        self.send_channel
            .send(HandleMessage::SendUdp {
                source_port: self.local_port,
                destination_port,
                data,
                res: res_tx,
            })
            .map_err(|_| {
                AdapterClosedError::new("adapter closed").into_io(std::io::ErrorKind::BrokenPipe)
            })?;
        match res_rx.await {
            Ok(r) => r,
            Err(_) => {
                Err(AdapterClosedError::new("adapter closed")
                    .into_io(std::io::ErrorKind::BrokenPipe))
            }
        }
    }
}

impl Drop for UdpSocketHandle {
    fn drop(&mut self) {
        let _ = self.send_channel.send(HandleMessage::UnbindUdp {
            port: self.local_port,
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::adapter::Adapter;
    use crate::packets::{IpParseError, TcpFlags, TcpPacket};
    use crate::testutil::*;
    use std::collections::HashMap as Map;
    use std::net::IpAddr;
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// Per-connection bookkeeping for the fake device.
    struct Conn {
        /// Next sequence number the device will send.
        seq: u32,
        /// Next sequence number the device expects from the host.
        ack: u32,
    }

    /// A minimal device-side TCP peer, driven on its own task.
    ///
    /// It completes handshakes on `open_ports`, **silently drops SYNs to any
    /// other port** (modelling a closed port on the device, which is what used
    /// to wedge the adapter's event loop), and echoes back whatever data it
    /// receives so a test can prove a stream is still alive end to end.
    fn spawn_fake_device(transport: tokio::io::DuplexStream, open_ports: Vec<u16>) {
        tokio::spawn(async move {
            let (mut rx, mut tx) = tokio::io::split(transport);
            let mut conns: Map<u16, Conn> = Map::new();
            let mut buf = vec![0u8; 1 << 16];
            let mut filled = 0usize;

            loop {
                // Parse out every whole packet currently buffered.
                loop {
                    let (tcp, consumed) =
                        match crate::packets::Ipv6Packet::parse(&buf[..filled], &None) {
                            IpParseError::Ok {
                                packet,
                                bytes_consumed,
                            } => match TcpPacket::parse(&packet.payload) {
                                Ok(t) => (t, bytes_consumed),
                                Err(_) => break,
                            },
                            _ => break,
                        };
                    buf.copy_within(consumed..filled, 0);
                    filled -= consumed;

                    let hp = tcp.source_port;
                    let target = tcp.destination_port;

                    if tcp.flags.syn && !tcp.flags.ack {
                        if !open_ports.contains(&target) {
                            continue; // closed port: no answer at all
                        }
                        conns.insert(
                            hp,
                            Conn {
                                seq: PEER_ISN + 1,
                                ack: tcp.sequence_number.wrapping_add(1),
                            },
                        );
                        let c = &conns[&hp];
                        let pkt = peer_ipv6_pkt_from(
                            target,
                            hp,
                            PEER_ISN,
                            c.ack,
                            TcpFlags {
                                syn: true,
                                ack: true,
                                ..Default::default()
                            },
                            &[],
                        );
                        if tx.write_all(&pkt).await.is_err() {
                            return;
                        }
                        continue;
                    }

                    if !tcp.payload.is_empty() {
                        let Some(c) = conns.get_mut(&hp) else {
                            continue;
                        };
                        if tcp.sequence_number != c.ack {
                            continue; // out of order; the test never does this
                        }
                        c.ack = c.ack.wrapping_add(tcp.payload.len() as u32);
                        let seq = c.seq;
                        c.seq = c.seq.wrapping_add(tcp.payload.len() as u32);
                        let (ack, payload) = (c.ack, tcp.payload.clone());
                        // Echo the bytes straight back, which also ACKs them.
                        let pkt = peer_ipv6_pkt_from(
                            target,
                            hp,
                            seq,
                            ack,
                            TcpFlags {
                                psh: true,
                                ack: true,
                                ..Default::default()
                            },
                            &payload,
                        );
                        if tx.write_all(&pkt).await.is_err() {
                            return;
                        }
                    }
                }

                match rx.read(&mut buf[filled..]).await {
                    Ok(0) | Err(_) => return,
                    Ok(n) => filled += n,
                }
            }
        });
    }

    fn handle_over_fake_device(open_ports: Vec<u16>) -> AdapterHandle {
        let (adapter_end, device_end) = tokio::io::duplex(1 << 18);
        spawn_fake_device(device_end, open_ports);
        Adapter::new(
            Box::new(TestTransport(adapter_end)),
            IpAddr::V6(HOST_IP),
            IpAddr::V6(PEER_IP),
        )
        .to_async_handle()
    }

    /// The headline guarantee: a connect to a port the device never answers
    /// must not stop an already-established stream from doing I/O.
    ///
    /// Before the handshake was made non-blocking, the adapter awaited the
    /// SYN-ACK inside its event loop, so this round-trip could not complete
    /// until the dead connect gave up — roughly 8–10 seconds later.
    #[tokio::test]
    async fn dead_connect_does_not_block_live_stream() {
        let mut handle = handle_over_fake_device(vec![PEER_PORT]);

        let mut live = handle.connect(PEER_PORT).await.expect("connect failed");

        // Start a connect to a closed port and leave it outstanding.
        let mut dialer = handle.clone();
        let dead = tokio::spawn(async move { dialer.connect(9999).await });

        // The live stream must keep working *now*, not after the dead connect
        // expires. A generous bound that is still far below the old stall.
        let round_trip = tokio::time::timeout(Duration::from_secs(2), async {
            live.write_all(b"ping").await.unwrap();
            let mut got = [0u8; 4];
            live.read_exact(&mut got).await.unwrap();
            got
        })
        .await
        .expect("live stream stalled while another connect was pending");
        assert_eq!(&round_trip, b"ping");

        // And the dead connect still reports a clean timeout of its own.
        let err = tokio::time::timeout(Duration::from_secs(20), dead)
            .await
            .expect("dead connect never settled")
            .unwrap()
            .expect_err("connect to a closed port should fail");
        assert_eq!(err.kind(), std::io::ErrorKind::TimedOut);
    }

    /// Several connects to a dead port at once must not multiply the damage,
    /// nor stop a live stream.
    #[tokio::test]
    async fn many_dead_connects_do_not_block_live_stream() {
        let mut handle = handle_over_fake_device(vec![PEER_PORT]);
        let mut live = handle.connect(PEER_PORT).await.expect("connect failed");

        let mut dials = Vec::new();
        for port in 9000..9008 {
            let mut d = handle.clone();
            dials.push(tokio::spawn(async move { d.connect(port).await }));
        }

        for i in 0..5u8 {
            let payload = [b'a' + i; 4];
            tokio::time::timeout(Duration::from_secs(2), async {
                live.write_all(&payload).await.unwrap();
                let mut got = [0u8; 4];
                live.read_exact(&mut got).await.unwrap();
                assert_eq!(got, payload);
            })
            .await
            .expect("live stream stalled while connects were pending");
        }

        for d in dials {
            let err = tokio::time::timeout(Duration::from_secs(20), d)
                .await
                .expect("a dead connect never settled")
                .unwrap()
                .expect_err("connect to a closed port should fail");
            assert_eq!(err.kind(), std::io::ErrorKind::TimedOut);
        }
    }

    /// A peer FIN must surface to the reader as end-of-stream (`Ok(0)`), not as
    /// a `BrokenPipe` error.
    #[tokio::test]
    async fn peer_fin_reads_as_eof_not_broken_pipe() {
        let (adapter_end, device_end) = tokio::io::duplex(1 << 18);
        let (mut dev_rx, mut dev_tx) = tokio::io::split(device_end);
        let mut handle = Adapter::new(
            Box::new(TestTransport(adapter_end)),
            IpAddr::V6(HOST_IP),
            IpAddr::V6(PEER_IP),
        )
        .to_async_handle();

        // Hand-run the handshake so the FIN's sequence numbers are exact.
        let connecting = tokio::spawn(async move {
            let s = handle.connect(PEER_PORT).await;
            (handle, s)
        });

        let syn = read_pkt(&mut dev_rx).await;
        assert!(syn.flags.syn);
        let hp = syn.source_port;
        dev_tx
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
        let (_handle, stream) = connecting.await.unwrap();
        let mut stream = stream.expect("connect failed");
        let _ack = read_pkt(&mut dev_rx).await;

        // Some data, then a FIN directly behind it.
        dev_tx
            .write_all(&peer_ipv6_pkt(
                hp,
                PEER_DATA_ISN,
                0,
                TcpFlags {
                    psh: true,
                    ack: true,
                    ..Default::default()
                },
                b"bye",
            ))
            .await
            .unwrap();
        dev_tx
            .write_all(&peer_ipv6_pkt(
                hp,
                PEER_DATA_ISN + 3,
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

        // The data arrives first.
        let mut got = [0u8; 3];
        tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut got))
            .await
            .expect("timed out waiting for data before the FIN")
            .expect("data sent before the FIN was lost");
        assert_eq!(&got, b"bye");

        // Then a clean EOF: `Ok(0)`, repeatedly, and never an error.
        for _ in 0..2 {
            let mut tail = [0u8; 8];
            let n = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut tail))
                .await
                .expect("timed out waiting for EOF")
                .expect("a clean FIN must not surface as an io error");
            assert_eq!(n, 0, "expected EOF after the peer's FIN");
        }
    }

    /// Complete a handshake through the public API and return the device-side
    /// halves plus the stream, so a test can act as the peer.
    async fn connected_stream(
        recv_window: usize,
    ) -> (
        u16,
        StreamHandle,
        tokio::io::ReadHalf<tokio::io::DuplexStream>,
        tokio::io::WriteHalf<tokio::io::DuplexStream>,
        AdapterHandle,
    ) {
        let (adapter_end, device_end) = tokio::io::duplex(1 << 20);
        let (mut dev_rx, mut dev_tx) = tokio::io::split(device_end);
        let mut adapter = Adapter::new(
            Box::new(TestTransport(adapter_end)),
            IpAddr::V6(HOST_IP),
            IpAddr::V6(PEER_IP),
        );
        adapter.set_recv_window(recv_window);
        let mut handle = adapter.to_async_handle();

        let connecting = tokio::spawn(async move {
            let s = handle.connect(PEER_PORT).await;
            (handle, s)
        });

        let syn = read_pkt(&mut dev_rx).await;
        assert!(syn.flags.syn);
        let hp = syn.source_port;
        dev_tx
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
        let (handle, stream) = connecting.await.unwrap();
        let stream = stream.expect("connect failed");
        let _ack = read_pkt(&mut dev_rx).await;
        (hp, stream, dev_rx, dev_tx, handle)
    }

    /// A reader that stops consuming must end up closing the window we
    /// advertise, all the way back to the peer.
    ///
    /// This is the whole backpressure chain: full reader channel -> `deliver`
    /// stops draining -> `read_buffer` fills -> advertised window shrinks ->
    /// peer stops. Every segment used to advertise a constant `u16::MAX - 1`
    /// (~16 MiB once scaled), so the peer was invited to keep sending no
    /// matter how far behind the reader was.
    #[tokio::test]
    async fn slow_reader_closes_the_advertised_window() {
        let recv_window = 16 * 1024;
        let (hp, mut stream, mut dev_rx, mut dev_tx, _handle) = connected_stream(recv_window).await;

        let chunk = vec![0xabu8; 4096];
        let mut seq = PEER_DATA_ISN;
        let mut windows = Vec::new();

        // Push without ever reading from `stream`.
        for _ in 0..64 {
            dev_tx
                .write_all(&peer_ipv6_pkt(
                    hp,
                    seq,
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
            let ack = tokio::time::timeout(Duration::from_secs(5), read_pkt(&mut dev_rx))
                .await
                .expect("adapter stopped acknowledging");
            windows.push(ack.window_size);
            seq = ack.acknowledgment_number;
            if ack.window_size == 0 {
                break;
            }
        }

        assert_eq!(
            windows.last().copied(),
            Some(0),
            "window never closed for an idle reader; advertised {windows:?}"
        );

        // Reading must reopen it.
        let mut sink = vec![0u8; 8192];
        let n = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut sink))
            .await
            .expect("read timed out")
            .expect("read failed");
        assert!(n > 0);
        // Drain a little more so `deliver` can move the buffer along.
        for _ in 0..4 {
            if tokio::time::timeout(Duration::from_millis(200), stream.read(&mut sink))
                .await
                .is_err()
            {
                break;
            }
        }

        // The peer must be *told* the window reopened. It is sitting on a zero
        // window and sending nothing, so this has to arrive unprompted rather
        // than riding along on a reply.
        let mut reopened = None;
        for _ in 0..8 {
            let Ok(pkt) = tokio::time::timeout(Duration::from_secs(2), read_pkt(&mut dev_rx)).await
            else {
                break;
            };
            if pkt.window_size > 0 {
                reopened = Some(pkt.window_size);
                break;
            }
        }
        assert!(
            reopened.is_some(),
            "peer was never told the window reopened after the reader drained"
        );
    }

    /// A connection that *fails* must be reported as an error even if the
    /// reader is far enough behind that its channel is full at the time.
    ///
    /// With a bounded channel, a terminal condition cannot always be delivered
    /// the moment it happens. Dropping the sender instead would present a
    /// connection reset to the reader as a clean end-of-stream, which is why
    /// EOF and failure are explicit events and an undelivered one is retried.
    #[tokio::test]
    async fn reset_is_reported_as_an_error_even_to_a_slow_reader() {
        let recv_window = 16 * 1024;
        let (hp, mut stream, mut dev_rx, mut dev_tx, _handle) = connected_stream(recv_window).await;

        // Fill the reader's channel without reading any of it.
        let chunk = vec![7u8; 4096];
        let mut seq = PEER_DATA_ISN;
        for _ in 0..24 {
            dev_tx
                .write_all(&peer_ipv6_pkt(
                    hp,
                    seq,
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
            let ack = tokio::time::timeout(Duration::from_secs(5), read_pkt(&mut dev_rx))
                .await
                .expect("adapter stopped acknowledging");
            seq = ack.acknowledgment_number;
            if ack.window_size == 0 {
                break;
            }
        }

        // Now reset the connection while the reader is still behind.
        dev_tx
            .write_all(&peer_ipv6_pkt(
                hp,
                seq,
                0,
                TcpFlags {
                    rst: true,
                    ..Default::default()
                },
                &[],
            ))
            .await
            .unwrap();

        // Drain. The buffered data may come first, but the stream must
        // ultimately report an error — never a clean EOF.
        let mut sink = vec![0u8; 8192];
        let mut outcome = None;
        for _ in 0..512 {
            match tokio::time::timeout(Duration::from_secs(5), stream.read(&mut sink)).await {
                Err(_) => panic!("stream stopped responding without reporting the reset"),
                Ok(Ok(0)) => {
                    outcome = Some(Err(()));
                    break;
                }
                Ok(Ok(_)) => continue,
                Ok(Err(e)) => {
                    outcome = Some(Ok(e));
                    break;
                }
            }
        }

        match outcome {
            Some(Ok(e)) => assert_eq!(
                e.kind(),
                std::io::ErrorKind::ConnectionReset,
                "wrong error kind for a peer RST"
            ),
            Some(Err(())) => {
                panic!("a connection reset was reported to the reader as a clean EOF")
            }
            None => panic!("stream never terminated"),
        }
    }

    // ------------------------------------------------------------------
    // Review blocker regression gates
    // ------------------------------------------------------------------

    /// Blocker #5 (TCP half-close / CLOSE_WAIT): after the peer sends FIN and
    /// our reader observes clean EOF, the local write half must remain open so
    /// we can still send a response; our FIN must not go out until the local
    /// `StreamHandle` drops.
    #[tokio::test]
    async fn half_close_peer_fin_still_allows_writing() {
        let (hp, mut stream, mut dev_rx, mut dev_tx, _handle) = connected_stream(64 * 1024).await;

        // Peer sends data + FIN.
        dev_tx
            .write_all(&peer_ipv6_pkt(
                hp,
                PEER_DATA_ISN,
                0,
                TcpFlags {
                    psh: true,
                    ack: true,
                    fin: true,
                    ..Default::default()
                },
                b"req",
            ))
            .await
            .unwrap();

        let fin_ack = read_pkt(&mut dev_rx).await;
        assert!(fin_ack.flags.ack);
        assert!(
            !fin_ack.flags.fin,
            "peer FIN must not immediately trigger a local FIN while our StreamHandle is alive"
        );

        let mut buf = Vec::new();
        stream.read_to_end(&mut buf).await.unwrap();
        assert_eq!(buf, b"req");
        // Subsequent read stays clean EOF (eof == true).
        let mut extra = [0u8; 8];
        assert_eq!(stream.read(&mut extra).await.unwrap(), 0);

        // Local side still writes a response after observing peer EOF!
        stream.write_all(b"resp").await.unwrap();
        stream.flush().await.unwrap();

        let resp = tokio::time::timeout(Duration::from_secs(2), read_pkt(&mut dev_rx))
            .await
            .expect("write after peer FIN never reached the wire");
        assert_eq!(resp.payload, b"resp");
        assert!(!resp.flags.fin);

        // Ack our response, then drop the local stream -> NOW our FIN arrives.
        let resp_end = resp.sequence_number.wrapping_add(resp.payload.len() as u32);
        dev_tx
            .write_all(&peer_ack_win(hp, resp_end, u16::MAX - 1))
            .await
            .unwrap();
        drop(stream);

        let local_fin = tokio::time::timeout(Duration::from_secs(2), read_pkt(&mut dev_rx))
            .await
            .expect("local FIN never arrived after dropping StreamHandle");
        assert!(local_fin.flags.fin);
        assert_eq!(local_fin.sequence_number, resp_end);
    }

    /// Blocker #6 (fail-closed StreamEvent + synchronous AdapterHandle::close):
    /// shutting down the adapter without a prior peer FIN must surface as
    /// `BrokenPipe` (never clean EOF), and `handle.close().await` must not
    /// return until the FIN has been written to the transport.
    #[tokio::test]
    async fn driver_shutdown_reports_broken_pipe_not_eof() {
        let (_hp, mut stream, mut dev_rx, _dev_tx, mut handle) = connected_stream(64 * 1024).await;

        handle.close().await.unwrap();

        // By the time `handle.close().await` returns, our FIN is already written
        // to the duplex buffer (no waiting required).
        let fin = tokio::time::timeout(Duration::from_millis(50), read_pkt(&mut dev_rx))
            .await
            .expect("AdapterHandle::close returned before FIN was flushed");
        assert!(fin.flags.fin);

        let mut buf = [0u8; 16];
        let err = stream
            .read(&mut buf)
            .await
            .expect_err("abrupt adapter shutdown must fail closed with BrokenPipe, not EOF");
        assert_eq!(err.kind(), std::io::ErrorKind::BrokenPipe);
    }

    /// Blocker #9: when `peer_window == 0`, continuous writes must hit
    /// backpressure instead of filling `write_buffer` without bound, and must
    /// resume as soon as the peer reopens its window.
    #[tokio::test]
    async fn write_backpressure_blocks_when_peer_window_is_zero() {
        let (adapter_end, device_end) = tokio::io::duplex(1 << 20);
        let (mut dev_rx, mut dev_tx) = tokio::io::split(device_end);
        let mut adapter = Adapter::new(
            Box::new(TestTransport(adapter_end)),
            IpAddr::V6(HOST_IP),
            IpAddr::V6(PEER_IP),
        );
        adapter.set_send_window(4096);
        let mut handle = adapter.to_async_handle();

        let connecting = tokio::spawn(async move {
            let s = handle.connect(PEER_PORT).await;
            (handle, s)
        });
        let syn = read_pkt(&mut dev_rx).await;
        let hp = syn.source_port;
        let initial_seq = syn.sequence_number.wrapping_add(1);
        dev_tx
            .write_all(&peer_ipv6_pkt_win(
                hp,
                PEER_ISN,
                initial_seq,
                TcpFlags {
                    syn: true,
                    ack: true,
                    ..Default::default()
                },
                0, // peer opens with zero receive window
                &[],
            ))
            .await
            .unwrap();
        let (_handle, stream) = connecting.await.unwrap();
        let mut stream = stream.expect("connect failed");
        let _ack = read_pkt(&mut dev_rx).await;

        // Try to write 64 KiB against a 4 KiB send_window and 0 peer_window:
        // must block in `write_all` rather than succeeding immediately.
        let writer = tokio::spawn(async move {
            stream.write_all(&vec![0x55u8; 64 * 1024]).await?;
            stream.flush().await?;
            Ok::<_, std::io::Error>(stream)
        });
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(
            !writer.is_finished(),
            "write_all completed against a zero peer window without backpressure"
        );

        // Now reopen peer's window and drain+ACK everything the adapter sends.
        dev_tx
            .write_all(&peer_ack_win(hp, initial_seq, u16::MAX - 1))
            .await
            .unwrap();

        let mut received = 0usize;
        let mut next_seq = initial_seq;
        while received < 64 * 1024 {
            let pkt = tokio::time::timeout(Duration::from_secs(5), read_pkt(&mut dev_rx))
                .await
                .expect("stalled draining backpressured writes");
            if pkt.payload.is_empty() {
                continue;
            }
            if pkt.sequence_number == next_seq {
                received += pkt.payload.len();
                next_seq = next_seq.wrapping_add(pkt.payload.len() as u32);
                dev_tx
                    .write_all(&peer_ack_win(hp, next_seq, u16::MAX - 1))
                    .await
                    .unwrap();
            }
        }

        let _stream = tokio::time::timeout(Duration::from_secs(5), writer)
            .await
            .expect("writer did not resume after peer reopened window")
            .unwrap()
            .unwrap();
    }

    /// Blocker #10: draining a slow reader's channel must wake the driver via
    /// `Notify` immediately rather than waiting on a 250ms polling timer.
    #[tokio::test]
    async fn window_reopens_immediately_via_notify_without_polling_delay() {
        let recv_window = 16 * 1024;
        let (hp, mut stream, mut dev_rx, mut dev_tx, _handle) = connected_stream(recv_window).await;

        let chunk = vec![0xcdu8; 4096];
        let mut seq = PEER_DATA_ISN;
        for _ in 0..64 {
            dev_tx
                .write_all(&peer_ipv6_pkt(
                    hp,
                    seq,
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
            let ack = read_pkt(&mut dev_rx).await;
            seq = ack.acknowledgment_number;
            if ack.window_size == 0 {
                break;
            }
        }

        // Drain the channel and measure how quickly the Window Update arrives.
        let mut sink = vec![0u8; 8192];
        let t0 = std::time::Instant::now();
        // Read enough to free a channel slot so `deliver()` drains `read_buffer`.
        let n = stream.read(&mut sink).await.unwrap();
        assert!(n > 0);
        let update = tokio::time::timeout(Duration::from_millis(120), read_pkt(&mut dev_rx))
            .await
            .expect("Window Update took >120ms (polling instead of Notify wakeup)");
        assert!(
            update.window_size > 0,
            "expected reopened window, got {} after {:?}",
            update.window_size,
            t0.elapsed()
        );
    }

    /// Blocker #4(a): on the real `AdapterHandle` path, inbound data arriving
    /// together with an ACK that unblocks our queued send must have its ACK
    /// piggybacked on the outgoing PSH segment rather than flushed as a
    /// separate bare ACK first.
    #[tokio::test]
    async fn handle_bidirectional_data_piggybacks_ack() {
        let (adapter_end, device_end) = tokio::io::duplex(1 << 20);
        let (mut dev_rx, mut dev_tx) = tokio::io::split(device_end);
        let adapter = Adapter::new(
            Box::new(TestTransport(adapter_end)),
            IpAddr::V6(HOST_IP),
            IpAddr::V6(PEER_IP),
        );
        let mut handle = adapter.to_async_handle();

        let connecting = tokio::spawn(async move {
            let s = handle.connect(PEER_PORT).await;
            (handle, s)
        });
        let syn = read_pkt(&mut dev_rx).await;
        let hp = syn.source_port;
        let initial_seq = syn.sequence_number.wrapping_add(1);
        dev_tx
            .write_all(&peer_ipv6_pkt_win(
                hp,
                PEER_ISN,
                initial_seq,
                TcpFlags {
                    syn: true,
                    ack: true,
                    ..Default::default()
                },
                0, // hold our reply in write_buffer until peer sends data + window
                &[],
            ))
            .await
            .unwrap();
        let (_handle, stream) = connecting.await.unwrap();
        let mut stream = stream.expect("connect failed");
        let _ack = read_pkt(&mut dev_rx).await;

        // Queue outbound data while peer_window == 0.
        stream.write_all(b"piggy").await.unwrap();
        stream.flush().await.unwrap();

        // Peer sends inbound data AND opens its receive window in one segment.
        dev_tx
            .write_all(&peer_ipv6_pkt_win(
                hp,
                PEER_DATA_ISN,
                initial_seq,
                TcpFlags {
                    psh: true,
                    ack: true,
                    ..Default::default()
                },
                4096,
                b"hello",
            ))
            .await
            .unwrap();

        // First packet on the wire must be our PSH carrying the piggybacked ACK,
        // NOT a bare ACK flushed ahead of `write_buffer_flush`.
        let first = tokio::time::timeout(Duration::from_secs(2), read_pkt(&mut dev_rx))
            .await
            .expect("expected piggybacked PSH");
        assert_eq!(
            first.payload, b"piggy",
            "expected outgoing PSH piggybacking the ACK, got bare ACK instead"
        );
        assert!(first.flags.ack);
        assert_eq!(first.acknowledgment_number, PEER_DATA_ISN + 5);
        assert!(
            tokio::time::timeout(Duration::from_millis(50), read_pkt(&mut dev_rx))
                .await
                .is_err(),
            "unexpected extra bare ACK after piggybacked PSH"
        );
    }

    /// Blocker #11: dropping a `connect()` future must cancel its pending SYN
    /// retransmissions instead of continuing to spam SYNs until connect timeout.
    #[tokio::test]
    async fn abandoned_connect_stops_retransmitting_syn() {
        let (adapter_end, device_end) = tokio::io::duplex(1 << 18);
        let (mut dev_rx, _dev_tx) = tokio::io::split(device_end);
        let adapter = Adapter::new(
            Box::new(TestTransport(adapter_end)),
            IpAddr::V6(HOST_IP),
            IpAddr::V6(PEER_IP),
        );
        let handle = adapter.to_async_handle();

        // Start connect to silent port, receive first SYN, then drop the future.
        let mut handle_clone = handle.clone();
        let task = tokio::spawn(async move { handle_clone.connect(9999).await });
        let syn1 = tokio::time::timeout(Duration::from_secs(2), read_pkt(&mut dev_rx))
            .await
            .expect("expected initial SYN");
        assert!(syn1.flags.syn);
        task.abort();
        let _ = task.await;

        // Trigger a loop turn via a harmless UDP bind so the driver prunes
        // `awaiting_connect` promptly, then verify no further SYNs go out.
        let _udp = handle.bind_udp(0).await.unwrap();
        // Drain at most one SYN if a retry was already racing the abort.
        let _ = tokio::time::timeout(Duration::from_millis(50), read_pkt(&mut dev_rx)).await;
        assert!(
            tokio::time::timeout(Duration::from_millis(600), read_pkt(&mut dev_rx))
                .await
                .is_err(),
            "abandoned connect kept retransmitting SYNs after caller dropped"
        );
    }

    /// `write_all` + immediate `drop(stream)` while inbound packets arrive (or
    /// while the peer's window is temporarily 0) must deliver all accepted
    /// writes BEFORE sending FIN: `deliver()` seeing `tx.is_closed()` must
    /// never race ahead of `rx` and call `begin_close` early.
    #[tokio::test]
    async fn write_all_then_immediate_drop_preserves_data_under_concurrent_inbound() {
        let (adapter_end, device_end) = tokio::io::duplex(1 << 20);
        let (mut dev_rx, mut dev_tx) = tokio::io::split(device_end);
        let mut adapter = Adapter::new(
            Box::new(TestTransport(adapter_end)),
            IpAddr::V6(HOST_IP),
            IpAddr::V6(PEER_IP),
        );
        adapter.set_send_window(4096);
        let mut handle = adapter.to_async_handle();

        let connecting = tokio::spawn(async move {
            let s = handle.connect(PEER_PORT).await;
            (handle, s)
        });
        let syn = read_pkt(&mut dev_rx).await;
        let hp = syn.source_port;
        let initial_seq = syn.sequence_number.wrapping_add(1);
        dev_tx
            .write_all(&peer_ipv6_pkt_win(
                hp,
                PEER_ISN,
                initial_seq,
                TcpFlags {
                    syn: true,
                    ack: true,
                    ..Default::default()
                },
                0, // peer starts with 0 window so queued writes stay pending
                &[],
            ))
            .await
            .unwrap();
        let (_handle, stream) = connecting.await.unwrap();
        let mut stream = stream.expect("connect failed");
        let _ack = read_pkt(&mut dev_rx).await;

        // Write a payload and immediately drop `stream` without calling flush:
        // `recv_channel` drops synchronously (making `tx.is_closed() == true`)
        // while `HandleMessage::Send` and `HandleMessage::Close` sit in `rx`.
        let payload = vec![0x42u8; 3000];
        stream.write_all(&payload).await.unwrap();
        drop(stream);

        // Immediately inject an inbound packet so `process_incoming()` +
        // `deliver()` can run against the closed `tx`, while keeping window=0
        // briefly before reopening it.
        dev_tx
            .write_all(&peer_ipv6_pkt_win(
                hp,
                PEER_DATA_ISN,
                initial_seq,
                TcpFlags {
                    psh: true,
                    ack: true,
                    ..Default::default()
                },
                0,
                b"ping",
            ))
            .await
            .unwrap();
        // Give the driver a turn to process the inbound packet.
        tokio::time::sleep(Duration::from_millis(20)).await;

        // Now open the peer's receive window and verify all 3000 bytes arrive
        // before FIN.
        dev_tx
            .write_all(&peer_ack_win(hp, initial_seq, u16::MAX - 1))
            .await
            .unwrap();

        let mut received = Vec::new();
        let mut next_seq = initial_seq;
        let mut saw_fin = false;
        for _ in 0..32 {
            let pkt = tokio::time::timeout(Duration::from_secs(3), read_pkt(&mut dev_rx))
                .await
                .expect("timed out waiting for data/FIN after write_all + drop");
            if !pkt.payload.is_empty() && pkt.sequence_number == next_seq {
                received.extend_from_slice(&pkt.payload);
                next_seq = next_seq.wrapping_add(pkt.payload.len() as u32);
                dev_tx
                    .write_all(&peer_ack_win(hp, next_seq, u16::MAX - 1))
                    .await
                    .unwrap();
            }
            if pkt.flags.fin {
                assert_eq!(
                    received.len(),
                    payload.len(),
                    "FIN arrived before all accepted write_all bytes were transmitted"
                );
                saw_fin = true;
                break;
            }
        }
        assert!(
            saw_fin,
            "expected orderly FIN after draining written payload"
        );
        assert_eq!(received, payload);
    }

    #[tokio::test]
    async fn udp_handle_bounds_queue_dropping_oldest_and_fails_on_stalled_transport() {
        use crate::packets::{Ipv6Packet, ProtocolNumber, UdpPacket};
        use std::sync::atomic::{AtomicBool, Ordering};

        // 1) Bounded UDP queue drops oldest datagrams on consumer lag.
        {
            let (adapter_end, device_end) = tokio::io::duplex(1 << 20);
            let (_dev_rx, mut dev_tx) = tokio::io::split(device_end);
            let adapter = Adapter::new(
                Box::new(TestTransport(adapter_end)),
                IpAddr::V6(HOST_IP),
                IpAddr::V6(PEER_IP),
            );
            let handle = adapter.to_async_handle();
            let udp = handle.bind_udp(7777).await.unwrap();

            let total = crate::adapter::MAX_UDP_QUEUE + 25;
            for i in 0..total {
                let udp_pkt = UdpPacket::create(
                    IpAddr::V6(PEER_IP),
                    IpAddr::V6(HOST_IP),
                    5000,
                    7777,
                    &(i as u32).to_be_bytes(),
                );
                let ip = Ipv6Packet::create(PEER_IP, HOST_IP, ProtocolNumber::Udp, 64, &udp_pkt);
                dev_tx.write_all(&ip).await.unwrap();
            }
            dev_tx.flush().await.unwrap();

            // Wait briefly for driver to ingest all datagrams into the bounded ring.
            tokio::time::sleep(Duration::from_millis(50)).await;

            let mut got = Vec::with_capacity(crate::adapter::MAX_UDP_QUEUE);
            for _ in 0..crate::adapter::MAX_UDP_QUEUE {
                let dg = tokio::time::timeout(Duration::from_secs(2), udp.recv())
                    .await
                    .expect("expected buffered UDP datagram")
                    .unwrap();
                got.push(u32::from_be_bytes(dg.data.as_slice().try_into().unwrap()));
            }
            let expected: Vec<u32> = (25..total as u32).collect();
            assert_eq!(
                got, expected,
                "UdpSocketHandle must drop oldest datagrams when exceeding MAX_UDP_QUEUE"
            );
            assert!(
                tokio::time::timeout(Duration::from_millis(30), udp.recv())
                    .await
                    .is_err(),
                "no stale extra datagrams should remain"
            );
        }

        // 2) Stalled underlying transport triggers write_timeout and wakes blocked UDP recv with BrokenPipe.
        {
            #[derive(Debug)]
            struct StallableTransport {
                inner: tokio::io::DuplexStream,
                stalled: Arc<AtomicBool>,
            }
            impl AsyncRead for StallableTransport {
                fn poll_read(
                    mut self: Pin<&mut Self>,
                    cx: &mut std::task::Context<'_>,
                    buf: &mut tokio::io::ReadBuf<'_>,
                ) -> Poll<std::io::Result<()>> {
                    Pin::new(&mut self.inner).poll_read(cx, buf)
                }
            }
            impl AsyncWrite for StallableTransport {
                fn poll_write(
                    mut self: Pin<&mut Self>,
                    cx: &mut std::task::Context<'_>,
                    buf: &[u8],
                ) -> Poll<std::io::Result<usize>> {
                    if self.stalled.load(Ordering::Acquire) {
                        return Poll::Pending;
                    }
                    Pin::new(&mut self.inner).poll_write(cx, buf)
                }
                fn poll_flush(
                    mut self: Pin<&mut Self>,
                    cx: &mut std::task::Context<'_>,
                ) -> Poll<std::io::Result<()>> {
                    if self.stalled.load(Ordering::Acquire) {
                        return Poll::Pending;
                    }
                    Pin::new(&mut self.inner).poll_flush(cx)
                }
                fn poll_shutdown(
                    mut self: Pin<&mut Self>,
                    cx: &mut std::task::Context<'_>,
                ) -> Poll<std::io::Result<()>> {
                    if self.stalled.load(Ordering::Acquire) {
                        return Poll::Pending;
                    }
                    Pin::new(&mut self.inner).poll_shutdown(cx)
                }
            }

            let (adapter_end, _device_end) = tokio::io::duplex(64 * 1024);
            let stalled = Arc::new(AtomicBool::new(true));
            let mut adapter = Adapter::new(
                Box::new(StallableTransport {
                    inner: adapter_end,
                    stalled: Arc::clone(&stalled),
                }),
                IpAddr::V6(HOST_IP),
                IpAddr::V6(PEER_IP),
            );
            adapter.set_write_timeout(Duration::from_millis(50));
            let mut handle = adapter.to_async_handle();
            let udp = handle.bind_udp(8888).await.unwrap();

            // Start a connect (queues a SYN into `outbox`) while writes are stalled -> driver hits
            // `write_timeout` in `flush_outbox`, terminates cleanly, and wakes BOTH `connect` and `udp.recv`.
            let recv_task = tokio::spawn(async move { udp.recv().await });
            let conn_err = tokio::time::timeout(Duration::from_secs(2), handle.connect(PEER_PORT))
                .await
                .expect("stalled transport must fail connect via write_timeout")
                .unwrap_err();
            assert_eq!(conn_err.kind(), std::io::ErrorKind::TimedOut);

            let udp_err = tokio::time::timeout(Duration::from_secs(2), recv_task)
                .await
                .expect("UDP recv must wake when driver exits on write_timeout")
                .unwrap()
                .unwrap_err();
            assert_eq!(udp_err.kind(), std::io::ErrorKind::BrokenPipe);
            assert!(
                handle.is_closed(),
                "handle must report closed after driver exits on write_timeout"
            );
        }
    }

    #[tokio::test]
    async fn adapter_handle_is_closed_tracks_close_and_transport_eof() {
        // 1) Explicit close transitions both the handle and its clones immediately.
        let mut handle = handle_over_fake_device(vec![PEER_PORT]);
        let clone = handle.clone();
        assert!(!handle.is_closed());
        assert!(!clone.is_closed());

        handle.close().await.unwrap();
        assert!(handle.is_closed(), "closed handle must report is_closed()");
        assert!(
            clone.is_closed(),
            "clones must observe is_closed() immediately after close()"
        );

        // 2) Transport EOF kills the driver and marks the handle closed before
        //    the stream reader even sees the resulting failure.
        let (adapter_end, device_end) = tokio::io::duplex(64 * 1024);
        let (mut dev_rx, mut dev_tx) = tokio::io::split(device_end);
        let peer_task = tokio::spawn(async move {
            let syn = read_pkt(&mut dev_rx).await;
            let syn_ack = peer_ipv6_pkt_from(
                syn.destination_port,
                syn.source_port,
                5000,
                syn.sequence_number.wrapping_add(1),
                TcpFlags {
                    syn: true,
                    ack: true,
                    ..Default::default()
                },
                &[],
            );
            dev_tx.write_all(&syn_ack).await.unwrap();
            let _ack = read_pkt(&mut dev_rx).await;
            // Drop both halves to simulate abrupt tunnel EOF.
        });
        let mut handle2 = Adapter::new(
            Box::new(TestTransport(adapter_end)),
            IpAddr::V6(HOST_IP),
            IpAddr::V6(PEER_IP),
        )
        .to_async_handle();
        assert!(!handle2.is_closed());

        let mut stream = handle2.connect(PEER_PORT).await.unwrap();
        peer_task.await.unwrap();
        let mut buf = [0u8; 16];
        let err = tokio::time::timeout(Duration::from_secs(2), stream.read(&mut buf))
            .await
            .expect("stream read must fail promptly on transport EOF")
            .unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::UnexpectedEof);
        assert!(
            handle2.is_closed(),
            "handle must already report is_closed() once transport EOF terminates the driver"
        );
    }

    #[tokio::test]
    async fn send_udp_write_error_immediately_fails_all_streams_and_closes_handle() {
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

        #[derive(Debug)]
        struct WriteFailTransport {
            inner: tokio::io::DuplexStream,
            fail_next_write: Arc<AtomicBool>,
            writes_after_arm: Arc<AtomicUsize>,
            armed: Arc<AtomicBool>,
        }
        impl AsyncRead for WriteFailTransport {
            fn poll_read(
                mut self: Pin<&mut Self>,
                cx: &mut std::task::Context<'_>,
                buf: &mut tokio::io::ReadBuf<'_>,
            ) -> Poll<std::io::Result<()>> {
                Pin::new(&mut self.inner).poll_read(cx, buf)
            }
        }
        impl AsyncWrite for WriteFailTransport {
            fn poll_write(
                mut self: Pin<&mut Self>,
                cx: &mut std::task::Context<'_>,
                buf: &[u8],
            ) -> Poll<std::io::Result<usize>> {
                if self.armed.load(Ordering::Acquire) {
                    self.writes_after_arm.fetch_add(1, Ordering::AcqRel);
                }
                if self.fail_next_write.swap(false, Ordering::AcqRel) {
                    return Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::BrokenPipe,
                        "simulated transport write failure",
                    )));
                }
                Pin::new(&mut self.inner).poll_write(cx, buf)
            }
            fn poll_flush(
                mut self: Pin<&mut Self>,
                cx: &mut std::task::Context<'_>,
            ) -> Poll<std::io::Result<()>> {
                Pin::new(&mut self.inner).poll_flush(cx)
            }
            fn poll_shutdown(
                mut self: Pin<&mut Self>,
                cx: &mut std::task::Context<'_>,
            ) -> Poll<std::io::Result<()>> {
                Pin::new(&mut self.inner).poll_shutdown(cx)
            }
        }

        let (adapter_end, device_end) = tokio::io::duplex(64 * 1024);
        // Keep the fake device alive so the transport read side never hits EOF on its own.
        spawn_fake_device(device_end, vec![PEER_PORT]);
        let fail_next_write = Arc::new(AtomicBool::new(false));
        let armed = Arc::new(AtomicBool::new(false));
        let writes_after_arm = Arc::new(AtomicUsize::new(0));
        let mut handle = Adapter::new(
            Box::new(WriteFailTransport {
                inner: adapter_end,
                fail_next_write: Arc::clone(&fail_next_write),
                writes_after_arm: Arc::clone(&writes_after_arm),
                armed: Arc::clone(&armed),
            }),
            IpAddr::V6(HOST_IP),
            IpAddr::V6(PEER_IP),
        )
        .to_async_handle();

        let mut live_tcp = handle.connect(PEER_PORT).await.unwrap();
        let udp_sender = handle.bind_udp(0).await.unwrap();
        let udp_waiter = handle.bind_udp(0).await.unwrap();
        let udp_recv_task = tokio::spawn(async move { udp_waiter.recv().await });

        // Fail exactly the UDP send write once; if `SendUdp` did not immediately
        // `fail_all` and exit the driver, the next loop's `write_buffer_flush`
        // would retry the queued packet and keep the driver alive.
        armed.store(true, Ordering::Release);
        fail_next_write.store(true, Ordering::Release);
        let send_err = udp_sender
            .send_to(9000, b"boom".to_vec())
            .await
            .expect_err("UDP send on broken transport must fail");
        assert_eq!(send_err.kind(), std::io::ErrorKind::BrokenPipe);
        assert!(is_adapter_closed(&send_err));

        // Immediately fail all sibling handles and stop the driver without retrying writes.
        assert!(
            handle.is_closed(),
            "SendUdp write error must immediately close the driver"
        );
        assert_eq!(
            writes_after_arm.load(Ordering::Acquire),
            1,
            "driver must exit immediately instead of retrying the failed outbox write"
        );
        let mut buf = [0u8; 16];
        let tcp_err = tokio::time::timeout(Duration::from_secs(2), live_tcp.read(&mut buf))
            .await
            .expect("live TCP stream must fail immediately on SendUdp transport error")
            .unwrap_err();
        assert_eq!(tcp_err.kind(), std::io::ErrorKind::BrokenPipe);
        assert!(is_adapter_closed(&tcp_err));

        let udp_err = tokio::time::timeout(Duration::from_secs(2), udp_recv_task)
            .await
            .expect("waiting UDP socket must fail immediately on SendUdp transport error")
            .unwrap()
            .unwrap_err();
        assert_eq!(udp_err.kind(), std::io::ErrorKind::BrokenPipe);
        assert!(is_adapter_closed(&udp_err));
    }

    #[tokio::test]
    async fn stream_handle_poll_shutdown_half_closes_write_side_while_keeping_read_side_open() {
        let (adapter_end, device_end) = tokio::io::duplex(1 << 18);
        let (mut dev_rx, mut dev_tx) = tokio::io::split(device_end);

        let peer_task = tokio::spawn(async move {
            // 1) 3-way handshake.
            let syn = read_pkt(&mut dev_rx).await;
            assert!(syn.flags.syn);
            let hp = syn.source_port;
            let mut peer_ack = syn.sequence_number.wrapping_add(1);
            let mut peer_seq = PEER_ISN;

            dev_tx
                .write_all(&peer_ipv6_pkt(
                    hp,
                    peer_seq,
                    peer_ack,
                    TcpFlags {
                        syn: true,
                        ack: true,
                        ..Default::default()
                    },
                    &[],
                ))
                .await
                .unwrap();
            peer_seq = peer_seq.wrapping_add(1);
            let _hs_ack = read_pkt(&mut dev_rx).await;

            // 2) Receive request data, ACK it, then wait explicitly for our TCP FIN.
            let mut received_req = Vec::new();
            let mut saw_fin = false;
            while !saw_fin {
                let pkt = tokio::time::timeout(Duration::from_secs(2), read_pkt(&mut dev_rx))
                    .await
                    .expect("expected request bytes or FIN after poll_shutdown");
                if !pkt.payload.is_empty() {
                    assert_eq!(pkt.sequence_number, peer_ack);
                    received_req.extend_from_slice(&pkt.payload);
                    peer_ack = peer_ack.wrapping_add(pkt.payload.len() as u32);
                }
                if pkt.flags.fin {
                    assert_eq!(
                        pkt.sequence_number.wrapping_add(pkt.payload.len() as u32),
                        peer_ack
                    );
                    peer_ack = peer_ack.wrapping_add(1);
                    saw_fin = true;
                }
                // ACK every request segment and the FIN (`FinWait1 -> FinWait2`).
                dev_tx
                    .write_all(&peer_ipv6_pkt(
                        hp,
                        peer_seq,
                        peer_ack,
                        TcpFlags {
                            ack: true,
                            ..Default::default()
                        },
                        &[],
                    ))
                    .await
                    .unwrap();
            }
            assert_eq!(received_req, b"GET /status HTTP/1.1\r\n\r\n");

            // 3) After client half-closed and entered `FinWait2`, send a 2-chunk HTTP response
            //    and confirm the client still ACKs incoming data and our eventual FIN.
            let part1 = b"HTTP/1.1 200 OK\r\n\r\n";
            dev_tx
                .write_all(&peer_ipv6_pkt(
                    hp,
                    peer_seq,
                    peer_ack,
                    TcpFlags {
                        psh: true,
                        ack: true,
                        ..Default::default()
                    },
                    part1,
                ))
                .await
                .unwrap();
            peer_seq = peer_seq.wrapping_add(part1.len() as u32);
            let ack1 = tokio::time::timeout(Duration::from_secs(2), read_pkt(&mut dev_rx))
                .await
                .expect("client must ACK data received in FinWait2");
            assert!(ack1.flags.ack && !ack1.flags.fin);
            assert_eq!(ack1.acknowledgment_number, peer_seq);

            let part2 = b"{\"ready\":true}";
            dev_tx
                .write_all(&peer_ipv6_pkt(
                    hp,
                    peer_seq,
                    peer_ack,
                    TcpFlags {
                        psh: true,
                        fin: true,
                        ack: true,
                        ..Default::default()
                    },
                    part2,
                ))
                .await
                .unwrap();
            peer_seq = peer_seq.wrapping_add(part2.len() as u32 + 1);
            let ack2 = tokio::time::timeout(Duration::from_secs(2), read_pkt(&mut dev_rx))
                .await
                .expect("client must ACK peer FIN in FinWait2");
            assert!(ack2.flags.ack && !ack2.flags.fin);
            assert_eq!(ack2.acknowledgment_number, peer_seq);

            // 4) Dropping the StreamHandle afterward must NOT emit a second FIN.
            let extra =
                tokio::time::timeout(Duration::from_millis(80), read_pkt(&mut dev_rx)).await;
            assert!(
                extra.is_err(),
                "must not emit a duplicate FIN after half-close + drop, got: {extra:?}"
            );
        });

        let mut handle = Adapter::new(
            Box::new(TestTransport(adapter_end)),
            IpAddr::V6(HOST_IP),
            IpAddr::V6(PEER_IP),
        )
        .to_async_handle();
        let mut stream = handle.connect(PEER_PORT).await.unwrap();

        stream
            .write_all(b"GET /status HTTP/1.1\r\n\r\n")
            .await
            .unwrap();
        stream.shutdown().await.unwrap();
        // Repeat shutdown must be idempotent and not emit another FIN.
        stream.shutdown().await.unwrap();

        // Further writes must fail with BrokenPipe while reads stay open.
        let write_err = stream
            .write_all(b"after-shutdown")
            .await
            .expect_err("write after poll_shutdown must fail");
        assert_eq!(write_err.kind(), std::io::ErrorKind::BrokenPipe);

        let mut resp = Vec::new();
        tokio::time::timeout(Duration::from_secs(2), stream.read_to_end(&mut resp))
            .await
            .expect("read_to_end must complete cleanly after write half-close")
            .unwrap();
        assert_eq!(resp, b"HTTP/1.1 200 OK\r\n\r\n{\"ready\":true}");

        drop(stream);
        peer_task.await.unwrap();
    }

    #[tokio::test]
    async fn stream_handle_poll_shutdown_reopens_receive_window_in_fin_wait2() {
        let (adapter_end, device_end) = tokio::io::duplex(1 << 18);
        let (mut dev_rx, mut dev_tx) = tokio::io::split(device_end);
        // With STREAM_CHANNEL_DEPTH=4 and recv_window=2048, sending 12 KiB in 2 KiB bursts fills
        // all 4 stream channel slots (8 KiB) plus the 2 KiB read_buffer (10 KiB) so the window
        // MUST close to 0 and reopen in FinWait2 for the final 2 KiB to arrive.
        let total_payload: Vec<u8> = (0..12 * 1024usize).map(|i| (i % 251) as u8).collect();
        let peer_payload = total_payload.clone();
        let zero_win_seen = Arc::new(Notify::new());
        let zero_win_peer = Arc::clone(&zero_win_seen);

        let peer_task = tokio::spawn(async move {
            let syn = read_pkt(&mut dev_rx).await;
            let hp = syn.source_port;
            let mut peer_ack = syn.sequence_number.wrapping_add(1);
            let mut peer_seq = PEER_ISN;

            dev_tx
                .write_all(&peer_ipv6_pkt(
                    hp,
                    peer_seq,
                    peer_ack,
                    TcpFlags {
                        syn: true,
                        ack: true,
                        ..Default::default()
                    },
                    &[],
                ))
                .await
                .unwrap();
            peer_seq = peer_seq.wrapping_add(1);
            let _hs_ack = read_pkt(&mut dev_rx).await;

            // Wait for client's FIN and ACK it to enter FinWait2.
            let fin = tokio::time::timeout(Duration::from_secs(2), read_pkt(&mut dev_rx))
                .await
                .expect("client must send FIN on shutdown");
            assert!(fin.flags.fin);
            peer_ack = fin.sequence_number.wrapping_add(1);
            dev_tx
                .write_all(&peer_ipv6_pkt(
                    hp,
                    peer_seq,
                    peer_ack,
                    TcpFlags {
                        ack: true,
                        ..Default::default()
                    },
                    &[],
                ))
                .await
                .unwrap();

            let mut offset = 0usize;
            let mut win = 2048usize;
            let mut in_flight = 0usize;
            let mut saw_zero_window = false;
            while offset < peer_payload.len() {
                while offset < peer_payload.len() && in_flight < win {
                    let n = (peer_payload.len() - offset).min(1024).min(win - in_flight);
                    let chunk = &peer_payload[offset..offset + n];
                    dev_tx
                        .write_all(&peer_ipv6_pkt(
                            hp,
                            peer_seq,
                            peer_ack,
                            TcpFlags {
                                psh: true,
                                ack: true,
                                ..Default::default()
                            },
                            chunk,
                        ))
                        .await
                        .unwrap();
                    peer_seq = peer_seq.wrapping_add(n as u32);
                    offset += n;
                    in_flight += n;
                }
                let ack = tokio::time::timeout(Duration::from_secs(2), read_pkt(&mut dev_rx))
                    .await
                    .expect("client must emit ACK / window update in FinWait2");
                let acked = ack
                    .acknowledgment_number
                    .wrapping_sub(peer_seq.wrapping_sub(in_flight as u32))
                    as usize;
                in_flight = in_flight.saturating_sub(acked);
                win = ack.window_size as usize;
                if win == 0 && !saw_zero_window {
                    saw_zero_window = true;
                    zero_win_peer.notify_one();
                }
            }
            assert!(
                saw_zero_window,
                "fixture must exercise zero-window closure and reopen in FinWait2"
            );
            // Send peer FIN and wait for the client's final ACK before closing the duplex.
            dev_tx
                .write_all(&peer_ipv6_pkt(
                    hp,
                    peer_seq,
                    peer_ack,
                    TcpFlags {
                        fin: true,
                        ack: true,
                        ..Default::default()
                    },
                    &[],
                ))
                .await
                .unwrap();
            peer_seq = peer_seq.wrapping_add(1);
            loop {
                let ack = tokio::time::timeout(Duration::from_secs(2), read_pkt(&mut dev_rx))
                    .await
                    .expect("client must ACK peer FIN in FinWait2");
                if ack.acknowledgment_number == peer_seq {
                    break;
                }
            }
        });

        let mut adapter = Adapter::new(
            Box::new(TestTransport(adapter_end)),
            IpAddr::V6(HOST_IP),
            IpAddr::V6(PEER_IP),
        );
        adapter.set_recv_window(2048);
        let mut handle = adapter.to_async_handle();
        let mut stream = handle.connect(PEER_PORT).await.unwrap();

        stream.shutdown().await.unwrap();
        // Wait deterministically until the peer observes window == 0 in FinWait2 before draining.
        tokio::time::timeout(Duration::from_secs(2), zero_win_seen.notified())
            .await
            .expect("peer must observe zero receive window in FinWait2");

        let mut got = Vec::new();
        tokio::time::timeout(Duration::from_secs(3), stream.read_to_end(&mut got))
            .await
            .expect("window reopen in FinWait2 must let full 12 KiB response complete")
            .unwrap();
        assert_eq!(got, total_payload);
        peer_task.await.unwrap();
    }

    #[tokio::test]
    async fn adapter_closed_error_distinguishes_driver_exit_from_stream_and_input_errors() {
        // Wrapper error verifying `is_adapter_closed` walks `.source()` chains.
        #[derive(Debug)]
        struct Wrapped(AdapterClosedError);
        impl std::fmt::Display for Wrapped {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                write!(f, "outer: {}", self.0)
            }
        }
        impl std::error::Error for Wrapped {
            fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
                Some(&self.0)
            }
        }
        let wrapped_io =
            std::io::Error::other(Wrapped(AdapterClosedError::new("transport dropped")));
        assert!(is_adapter_closed(&wrapped_io));
        assert!(!is_adapter_closed(&std::io::Error::new(
            std::io::ErrorKind::BrokenPipe,
            "adapter closed",
        )));

        // 1) Explicit `AdapterHandle::close()`: active stream read/write/shutdown, UDP recv/send_to,
        //    and subsequent handle calls all carry `AdapterClosedError` with preserved `ErrorKind`.
        {
            let (adapter_end, test_end) = tokio::io::duplex(1 << 16);
            spawn_fake_device(test_end, vec![PEER_PORT]);
            let adapter = Adapter::try_new(
                Box::new(TestTransport(adapter_end)),
                IpAddr::V6(HOST_IP),
                IpAddr::V6(PEER_IP),
            )
            .unwrap();
            let mut handle = adapter.to_async_handle();
            let mut s_read = handle.connect(PEER_PORT).await.unwrap();
            let mut s_write = handle.connect(PEER_PORT).await.unwrap();
            let mut s_shut = handle.connect(PEER_PORT).await.unwrap();
            let udp = handle.bind_udp(0).await.unwrap();

            handle.close().await.unwrap();

            let mut buf = [0u8; 16];
            let err = s_read.read(&mut buf).await.unwrap_err();
            assert_eq!(err.kind(), std::io::ErrorKind::BrokenPipe);
            assert!(is_adapter_closed(&err));
            assert!(
                err.get_ref()
                    .and_then(|e| e.downcast_ref::<AdapterClosedError>())
                    .is_some()
            );

            let err = s_write.write_all(b"hi").await.unwrap_err();
            assert_eq!(err.kind(), std::io::ErrorKind::BrokenPipe);
            assert!(is_adapter_closed(&err));

            let err = s_shut.shutdown().await.unwrap_err();
            assert_eq!(err.kind(), std::io::ErrorKind::BrokenPipe);
            assert!(is_adapter_closed(&err));

            let err = udp.recv().await.unwrap_err();
            assert_eq!(err.kind(), std::io::ErrorKind::BrokenPipe);
            assert!(is_adapter_closed(&err));

            let err = udp.send_to(9000, b"pkt".to_vec()).await.unwrap_err();
            assert_eq!(err.kind(), std::io::ErrorKind::BrokenPipe);
            assert!(is_adapter_closed(&err));

            let err = handle.connect(PEER_PORT).await.unwrap_err();
            assert_eq!(err.kind(), std::io::ErrorKind::NetworkUnreachable);
            assert!(is_adapter_closed(&err));

            let err = handle.bind_udp(0).await.unwrap_err();
            assert_eq!(err.kind(), std::io::ErrorKind::NetworkUnreachable);
            assert!(is_adapter_closed(&err));

            let err = handle.close().await.unwrap_err();
            assert_eq!(err.kind(), std::io::ErrorKind::NetworkUnreachable);
            assert!(is_adapter_closed(&err));
        }

        // 2) Transport EOF (`UnexpectedEof`) yields `AdapterClosedError` on idle stream, pending
        //    connect, UDP recv, AND on a stream whose bounded recv channel was full when EOF hit.
        {
            let (adapter_end, test_end) = tokio::io::duplex(1 << 18);
            let (mut dev_rx, mut dev_tx) = tokio::io::split(test_end);

            let (filled_tx, filled_rx) = oneshot::channel::<()>();
            let (tx_drop_transport, rx_drop_transport) = oneshot::channel::<()>();
            let peer = tokio::spawn(async move {
                // Accept two streams: stream 1 stays idle, stream 2 gets flooded to fill its recv channel.
                let mut hps = Vec::new();
                for _ in 0..2 {
                    let syn = read_pkt(&mut dev_rx).await;
                    assert!(syn.flags.syn);
                    let hp = syn.source_port;
                    let ack = syn.sequence_number.wrapping_add(1);
                    dev_tx
                        .write_all(&peer_ipv6_pkt(
                            hp,
                            PEER_ISN,
                            ack,
                            TcpFlags {
                                syn: true,
                                ack: true,
                                ..Default::default()
                            },
                            &[],
                        ))
                        .await
                        .unwrap();
                    let _ = read_pkt(&mut dev_rx).await;
                    hps.push((hp, ack));
                }
                let (hp_full, ack_full) = hps[1];
                // Push 5 separate segments so STREAM_CHANNEL_DEPTH (4) fills and extra stays in read_buffer.
                let mut seq = PEER_DATA_ISN;
                for i in 0u8..5 {
                    let chunk = vec![i; 1024];
                    dev_tx
                        .write_all(&peer_ipv6_pkt(
                            hp_full,
                            seq,
                            ack_full,
                            TcpFlags {
                                psh: true,
                                ack: true,
                                ..Default::default()
                            },
                            &chunk,
                        ))
                        .await
                        .unwrap();
                    seq = seq.wrapping_add(chunk.len() as u32);
                    // Wait for ACK so each segment is delivered as a separate chunk into the channel.
                    let _ = read_pkt(&mut dev_rx).await;
                }
                let _ = filled_tx.send(());
                let _ = rx_drop_transport.await;
                drop(dev_tx);
                drop(dev_rx);
            });

            let adapter = Adapter::try_new(
                Box::new(TestTransport(adapter_end)),
                IpAddr::V6(HOST_IP),
                IpAddr::V6(PEER_IP),
            )
            .unwrap();
            let mut handle = adapter.to_async_handle();
            let mut s_idle = handle.connect(PEER_PORT).await.unwrap();
            let mut s_full = handle.connect(PEER_PORT).await.unwrap();
            let udp = handle.bind_udp(0).await.unwrap();

            // Wait deterministically until s_full's recv channel is full, then kill the transport.
            let _ = filled_rx.await;
            let _ = tx_drop_transport.send(());
            peer.await.unwrap();

            let mut buf = [0u8; 64];
            let err = s_idle.read(&mut buf).await.unwrap_err();
            assert_eq!(err.kind(), std::io::ErrorKind::UnexpectedEof);
            assert!(is_adapter_closed(&err));

            let err = udp.recv().await.unwrap_err();
            assert_eq!(err.kind(), std::io::ErrorKind::BrokenPipe);
            assert!(is_adapter_closed(&err));

            // Drain already-buffered chunks from s_full, then verify the terminal error is AdapterClosedError.
            let mut big = [0u8; 4096];
            let err = loop {
                match s_full.read(&mut big).await {
                    Ok(0) => panic!("full-channel transport EOF must not read as clean EOF"),
                    Ok(_) => continue,
                    Err(e) => break e,
                }
            };
            assert!(
                is_adapter_closed(&err),
                "full-channel transport EOF must still report AdapterClosedError, got {err:?}"
            );
        }

        // 2b) Transport write timeout (`TimedOut`) produces `is_adapter_closed(&err) == true`
        //     (contrasting with per-stream connect/retransmit `TimedOut` below).
        {
            #[derive(Debug)]
            struct StalledWriteTransport;
            impl AsyncRead for StalledWriteTransport {
                fn poll_read(
                    self: Pin<&mut Self>,
                    _cx: &mut std::task::Context<'_>,
                    _buf: &mut tokio::io::ReadBuf<'_>,
                ) -> Poll<std::io::Result<()>> {
                    Poll::Pending
                }
            }
            impl AsyncWrite for StalledWriteTransport {
                fn poll_write(
                    self: Pin<&mut Self>,
                    _cx: &mut std::task::Context<'_>,
                    _buf: &[u8],
                ) -> Poll<Result<usize, std::io::Error>> {
                    Poll::Pending
                }
                fn poll_flush(
                    self: Pin<&mut Self>,
                    _cx: &mut std::task::Context<'_>,
                ) -> Poll<Result<(), std::io::Error>> {
                    Poll::Pending
                }
                fn poll_shutdown(
                    self: Pin<&mut Self>,
                    _cx: &mut std::task::Context<'_>,
                ) -> Poll<Result<(), std::io::Error>> {
                    Poll::Ready(Ok(()))
                }
            }
            let mut adapter = Adapter::try_new(
                Box::new(StalledWriteTransport),
                IpAddr::V6(HOST_IP),
                IpAddr::V6(PEER_IP),
            )
            .unwrap();
            adapter.set_write_timeout(Duration::from_millis(50));
            let mut handle = adapter.to_async_handle();
            let err = handle.connect(PEER_PORT).await.unwrap_err();
            assert_eq!(err.kind(), std::io::ErrorKind::TimedOut);
            assert!(
                is_adapter_closed(&err),
                "transport write timeout must carry AdapterClosedError"
            );
        }

        // 3) Negative cases (per-stream RST, per-stream timeout, local close/shutdown, displaced UDP
        //    bind, oversized UDP send_to) must NOT report `is_adapter_closed` and must keep healthy
        //    sibling streams alive.
        {
            let (adapter_end, test_end) = tokio::io::duplex(1 << 18);
            let (mut dev_rx, mut dev_tx) = tokio::io::split(test_end);

            let (rst_port_tx, rst_port_rx) = oneshot::channel::<()>();
            let peer = tokio::spawn(async move {
                // Accept 3 connections on PEER_PORT:
                // - conn 0: will receive a peer RST
                // - conn 1: healthy sibling that echoes bytes
                // - conn 2: locally closed/shutdown by client
                let mut conns: Map<u16, (u32, u32)> = Map::new();
                let mut accepted = Vec::new();
                let mut rst_rx = Some(rst_port_rx);
                let mut rst_sent = false;
                loop {
                    tokio::select! {
                        biased;
                        Ok(()) = async {
                            match rst_rx.as_mut() {
                                Some(rx) => rx.await,
                                None => std::future::pending().await,
                            }
                        }, if !rst_sent => {
                            rst_sent = true;
                            rst_rx = None;
                            if let Some(&hp_rst) = accepted.first() {
                                let (pseq, pack) = conns[&hp_rst];
                                let _ = dev_tx
                                    .write_all(&peer_ipv6_pkt(
                                        hp_rst,
                                        pseq,
                                        pack,
                                        TcpFlags { rst: true, ..Default::default() },
                                        &[],
                                    ))
                                    .await;
                            }
                        }
                        pkt_res = async {
                            let mut hdr = [0u8; 40];
                            dev_rx.read_exact(&mut hdr).await?;
                            let plen = u16::from_be_bytes([hdr[4], hdr[5]]) as usize;
                            let next_hdr = hdr[6];
                            let mut body = vec![0u8; plen];
                            dev_rx.read_exact(&mut body).await?;
                            Ok::<(u8, Vec<u8>), std::io::Error>((next_hdr, body))
                        } => {
                            let Ok((next_hdr, body)) = pkt_res else { break };
                            if next_hdr == crate::packets::ProtocolNumber::Udp as u8 {
                                // Echo valid UDP back to source port.
                                if let Ok(u) = crate::packets::UdpPacket::parse(&body) {
                                    let reply = crate::packets::UdpPacket::create(
                                        IpAddr::V6(PEER_IP),
                                        IpAddr::V6(HOST_IP),
                                        u.destination_port,
                                        u.source_port,
                                        &u.payload,
                                    );
                                    let ip = crate::packets::Ipv6Packet::create(
                                        PEER_IP,
                                        HOST_IP,
                                        crate::packets::ProtocolNumber::Udp,
                                        64,
                                        &reply,
                                    );
                                    let _ = dev_tx.write_all(&ip).await;
                                }
                                continue;
                            }
                            if next_hdr != crate::packets::ProtocolNumber::Tcp as u8 {
                                continue;
                            }
                            let tcp = TcpPacket::parse(&body).unwrap();
                            if tcp.flags.syn && tcp.destination_port == PEER_PORT {
                                let hp = tcp.source_port;
                                let ack = tcp.sequence_number.wrapping_add(1);
                                conns.insert(hp, (PEER_DATA_ISN, ack));
                                accepted.push(hp);
                                let _ = dev_tx
                                    .write_all(&peer_ipv6_pkt(
                                        hp,
                                        PEER_ISN,
                                        ack,
                                        TcpFlags { syn: true, ack: true, ..Default::default() },
                                        &[],
                                    ))
                                    .await;
                            } else if !tcp.payload.is_empty()
                                && let Some((pseq, pack)) = conns.get_mut(&tcp.source_port)
                            {
                                *pack = tcp.sequence_number.wrapping_add(tcp.payload.len() as u32);
                                let _ = dev_tx
                                    .write_all(&peer_ipv6_pkt(
                                        tcp.source_port,
                                        *pseq,
                                        *pack,
                                        TcpFlags { psh: true, ack: true, ..Default::default() },
                                        &tcp.payload,
                                    ))
                                    .await;
                                *pseq = pseq.wrapping_add(tcp.payload.len() as u32);
                            }
                        }
                    }
                }
            });

            let mut adapter = Adapter::try_new(
                Box::new(TestTransport(adapter_end)),
                IpAddr::V6(HOST_IP),
                IpAddr::V6(PEER_IP),
            )
            .unwrap();
            adapter.set_connect_timeout(Duration::from_millis(120));
            let mut handle = adapter.to_async_handle();

            let mut s_rst = handle.connect(PEER_PORT).await.unwrap();
            let mut s_healthy = handle.connect(PEER_PORT).await.unwrap();
            let mut s_local = handle.connect(PEER_PORT).await.unwrap();

            // 3a) Peer RST on s_rst -> ConnectionReset, NOT AdapterClosedError.
            let _ = rst_port_tx.send(());
            let mut buf = [0u8; 16];
            let err = s_rst.read(&mut buf).await.unwrap_err();
            assert_eq!(err.kind(), std::io::ErrorKind::ConnectionReset);
            assert!(!is_adapter_closed(&err));
            assert!(
                err.get_ref()
                    .and_then(|e| e.downcast_ref::<AdapterClosedError>())
                    .is_none()
            );

            // 3b) Single-stream connect timeout to silent port -> TimedOut, NOT AdapterClosedError.
            let err = handle.connect(9999).await.unwrap_err();
            assert_eq!(err.kind(), std::io::ErrorKind::TimedOut);
            assert!(!is_adapter_closed(&err));

            // 3c) Local write-shutdown & local close -> BrokenPipe, NOT AdapterClosedError.
            s_local.shutdown().await.unwrap();
            let err = s_local.write_all(b"nope").await.unwrap_err();
            assert_eq!(err.kind(), std::io::ErrorKind::BrokenPipe);
            assert!(!is_adapter_closed(&err));
            s_local.close();
            let err = s_local.write_all(b"nope2").await.unwrap_err();
            assert_eq!(err.kind(), std::io::ErrorKind::BrokenPipe);
            assert!(!is_adapter_closed(&err));
            // Give driver a beat to process HandleMessage::Close and drop `tx`.
            tokio::time::sleep(Duration::from_millis(20)).await;
            let err = s_local.read(&mut buf).await.unwrap_err();
            assert_eq!(err.kind(), std::io::ErrorKind::BrokenPipe);
            assert!(!is_adapter_closed(&err));

            // 3d) Displaced UDP bind -> BrokenPipe, NOT AdapterClosedError.
            let udp_old = handle.bind_udp(45000).await.unwrap();
            let udp_new = handle.bind_udp(45000).await.unwrap();
            let err = udp_old.recv().await.unwrap_err();
            assert_eq!(err.kind(), std::io::ErrorKind::BrokenPipe);
            assert!(!is_adapter_closed(&err));

            // 3e) Oversized UDP send_to -> InvalidInput, NOT AdapterClosedError, and driver stays alive!
            let err = udp_new
                .send_to(50000, vec![0x99u8; crate::packets::MAX_UDP_PAYLOAD + 1])
                .await
                .unwrap_err();
            assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
            assert!(!is_adapter_closed(&err));
            assert!(!handle.is_closed());

            // Sibling UDP socket and sibling TCP stream must continue working cleanly.
            udp_new.send_to(50000, b"ping".to_vec()).await.unwrap();
            let dg = tokio::time::timeout(Duration::from_secs(1), udp_new.recv())
                .await
                .expect("sibling UDP must stay alive after oversized send_to")
                .unwrap();
            assert_eq!(dg.data, b"ping");

            s_healthy.write_all(b"still-alive").await.unwrap();
            let mut echo = [0u8; 11];
            tokio::time::timeout(Duration::from_secs(1), s_healthy.read_exact(&mut echo))
                .await
                .expect("sibling TCP must stay alive after RST, timeout, and oversized UDP")
                .unwrap();
            assert_eq!(&echo, b"still-alive");

            handle.close().await.unwrap();
            let _ = peer.await;
        }

        // 4) Mismatched IPv4/IPv6 AdapterHandle returns InvalidInput (NOT AdapterClosedError).
        {
            let (adapter_end, _test_end) = tokio::io::duplex(1024);
            let adapter = Adapter::new(
                Box::new(TestTransport(adapter_end)),
                IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 1)),
                IpAddr::V6(PEER_IP),
            );
            let mut handle = adapter.to_async_handle();
            let err = handle.connect(PEER_PORT).await.unwrap_err();
            assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
            assert!(!is_adapter_closed(&err));
            let err = handle.bind_udp(0).await.unwrap_err();
            assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
            assert!(!is_adapter_closed(&err));
            assert!(!handle.is_closed());
            handle.close().await.unwrap();
        }
    }

    /// Dropping a `StreamHandle` immediately after `shutdown().await` while in
    /// `FinWait1` or `FinWait2` must still retransmit an unacked FIN and ACK
    /// the peer's late FIN cleanly.
    #[tokio::test]
    async fn stream_handle_drop_after_shutdown_completes_fin_wait_1_and_2() {
        let (adapter_end, test_end) = tokio::io::duplex(1 << 18);
        let (mut dev_rx, mut dev_tx) = tokio::io::split(test_end);

        let (fin1_dropped_tx, fin1_dropped_rx) = oneshot::channel::<()>();
        let (fin1_done_tx, fin1_done_rx) = oneshot::channel::<()>();
        let (fin2_entered_tx, fin2_entered_rx) = oneshot::channel::<()>();
        let (fin2_dropped_tx, fin2_dropped_rx) = oneshot::channel::<()>();

        let peer = tokio::spawn(async move {
            // Stream 1: test dropping in FinWait1 (drop first FIN, wait for retransmit, ACK + peer FIN, expect final ACK).
            let syn1 = read_pkt(&mut dev_rx).await;
            let hp1 = syn1.source_port;
            let ack1 = syn1.sequence_number.wrapping_add(1);
            dev_tx
                .write_all(&peer_ipv6_pkt(
                    hp1,
                    PEER_ISN,
                    ack1,
                    TcpFlags {
                        syn: true,
                        ack: true,
                        ..Default::default()
                    },
                    &[],
                ))
                .await
                .unwrap();
            let _ = read_pkt(&mut dev_rx).await; // handshake ACK

            // Receive initial FIN from `stream1.shutdown()`, simulate packet loss, let client drop stream1.
            let fin1_first = read_pkt(&mut dev_rx).await;
            assert!(fin1_first.flags.fin);
            let _ = fin1_dropped_rx.await;

            // Even though client dropped `stream1`, driver must keep retransmitting FIN!
            let fin1_retx = tokio::time::timeout(Duration::from_secs(2), read_pkt(&mut dev_rx))
                .await
                .expect("dropped FinWait1 stream must still retransmit unacked FIN");
            assert!(fin1_retx.flags.fin);
            assert_eq!(fin1_retx.sequence_number, fin1_first.sequence_number);

            // Peer ACKs our FIN and sends peer FIN; client must still ACK peer FIN.
            dev_tx
                .write_all(&peer_ipv6_pkt(
                    hp1,
                    PEER_DATA_ISN,
                    fin1_retx.sequence_number.wrapping_add(1),
                    TcpFlags {
                        fin: true,
                        ack: true,
                        ..Default::default()
                    },
                    &[],
                ))
                .await
                .unwrap();
            let ack_peer_fin1 = tokio::time::timeout(Duration::from_secs(2), read_pkt(&mut dev_rx))
                .await
                .expect("dropped FinWait1/2 stream must still ACK peer FIN");
            assert!(ack_peer_fin1.flags.ack && !ack_peer_fin1.flags.fin);
            assert_eq!(
                ack_peer_fin1.acknowledgment_number,
                PEER_DATA_ISN.wrapping_add(1)
            );
            let _ = fin1_done_tx.send(());

            // Stream 2: test dropping in FinWait2 before peer FIN arrives.
            let syn2 = read_pkt(&mut dev_rx).await;
            let hp2 = syn2.source_port;
            let ack2 = syn2.sequence_number.wrapping_add(1);
            dev_tx
                .write_all(&peer_ipv6_pkt(
                    hp2,
                    PEER_ISN,
                    ack2,
                    TcpFlags {
                        syn: true,
                        ack: true,
                        ..Default::default()
                    },
                    &[],
                ))
                .await
                .unwrap();
            let _ = read_pkt(&mut dev_rx).await; // handshake ACK

            let fin2 = read_pkt(&mut dev_rx).await;
            assert!(fin2.flags.fin);
            // ACK client FIN so client enters FinWait2.
            dev_tx
                .write_all(&peer_ipv6_pkt(
                    hp2,
                    PEER_DATA_ISN,
                    fin2.sequence_number.wrapping_add(1),
                    TcpFlags {
                        ack: true,
                        ..Default::default()
                    },
                    &[],
                ))
                .await
                .unwrap();
            let _ = fin2_entered_tx.send(());
            let _ = fin2_dropped_rx.await;
            tokio::time::sleep(Duration::from_millis(25)).await;

            // Peer sends late data + peer FIN after client already dropped `stream2`.
            let late = b"late-fin2";
            dev_tx
                .write_all(&peer_ipv6_pkt(
                    hp2,
                    PEER_DATA_ISN,
                    fin2.sequence_number.wrapping_add(1),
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
            let ack_peer_fin2 = tokio::time::timeout(Duration::from_secs(2), read_pkt(&mut dev_rx))
                .await
                .expect("dropped FinWait2 stream must still ACK late peer FIN");
            assert!(ack_peer_fin2.flags.ack && !ack_peer_fin2.flags.fin);
            assert_eq!(
                ack_peer_fin2.acknowledgment_number,
                PEER_DATA_ISN.wrapping_add(late.len() as u32 + 1)
            );
            (dev_rx, dev_tx)
        });

        let adapter = Adapter::try_new(
            Box::new(TestTransport(adapter_end)),
            IpAddr::V6(HOST_IP),
            IpAddr::V6(PEER_IP),
        )
        .unwrap();
        let mut handle = adapter.to_async_handle();

        // Stream 1: shutdown then drop while in FinWait1.
        let mut s1 = handle.connect(PEER_PORT).await.unwrap();
        s1.shutdown().await.unwrap();
        drop(s1);
        let _ = fin1_dropped_tx.send(());
        let _ = fin1_done_rx.await;

        // Stream 2: shutdown, wait for peer to ACK into FinWait2, then drop before peer FIN.
        let mut s2 = handle.connect(PEER_PORT).await.unwrap();
        s2.shutdown().await.unwrap();
        let _ = fin2_entered_rx.await;
        tokio::time::sleep(Duration::from_millis(20)).await;
        drop(s2);
        let _ = fin2_dropped_tx.send(());

        let _transport = peer.await.unwrap();
        handle.close().await.unwrap();
    }

    /// `write_all(non_empty) -> shutdown().await -> drop(stream)` while the
    /// written data is still unacknowledged must NOT bypass `FinWait1`/`FinWait2`:
    /// after the peer ACKs the data, the emitted FIN is retransmitted if lost
    /// and the peer's late FIN is still ACKed.
    #[tokio::test]
    async fn stream_handle_write_all_shutdown_drop_with_unacked_data_completes_fin_wait_1() {
        let (adapter_end, test_end) = tokio::io::duplex(1 << 18);
        let (mut dev_rx, mut dev_tx) = tokio::io::split(test_end);
        let (dropped_tx, dropped_rx) = oneshot::channel::<()>();

        let peer = tokio::spawn(async move {
            let syn = read_pkt(&mut dev_rx).await;
            assert!(syn.flags.syn);
            let hp = syn.source_port;
            let isn_ack = syn.sequence_number.wrapping_add(1);
            dev_tx
                .write_all(&peer_ipv6_pkt(
                    hp,
                    PEER_ISN,
                    isn_ack,
                    TcpFlags {
                        syn: true,
                        ack: true,
                        ..Default::default()
                    },
                    &[],
                ))
                .await
                .unwrap();
            let _hs_ack = read_pkt(&mut dev_rx).await;

            // Receive request payload WITHOUT ACKing it yet while client runs `shutdown().await` + `drop(stream)`.
            let psh = read_pkt(&mut dev_rx).await;
            assert_eq!(psh.payload, b"request-payload");
            let data_end = psh.sequence_number.wrapping_add(psh.payload.len() as u32);

            // Wait until client has finished `shutdown().await` and dropped `stream`, and give the
            // driver a beat to process `HandleMessage::Close` while `b"request-payload"` is unacked.
            let _ = dropped_rx.await;
            tokio::time::sleep(Duration::from_millis(25)).await;

            // Now ACK the request payload: driver drains into `FinWait1` and sends FIN.
            dev_tx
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

            // Read initial FIN (may arrive after a data retransmit if RTO ticked first).
            let fin1 = loop {
                let pkt = tokio::time::timeout(Duration::from_secs(2), read_pkt(&mut dev_rx))
                    .await
                    .expect("FIN must arrive after data is ACKed");
                if pkt.flags.fin {
                    break pkt;
                }
            };
            assert_eq!(fin1.sequence_number, data_end);

            // Drop the first FIN (don't ACK it): client must retransmit FIN!
            let fin_retx = tokio::time::timeout(Duration::from_secs(2), read_pkt(&mut dev_rx))
                .await
                .expect("write_all+shutdown+drop stream must retransmit lost FIN in FinWait1");
            assert!(fin_retx.flags.fin);
            assert_eq!(fin_retx.sequence_number, data_end);

            // ACK our FIN and send peer FIN; client must ACK peer FIN cleanly.
            dev_tx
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
            let ack_peer_fin = tokio::time::timeout(Duration::from_secs(2), read_pkt(&mut dev_rx))
                .await
                .expect("write_all+shutdown+drop stream must still ACK peer FIN");
            assert!(ack_peer_fin.flags.ack && !ack_peer_fin.flags.fin);
            assert_eq!(
                ack_peer_fin.acknowledgment_number,
                PEER_DATA_ISN.wrapping_add(1)
            );
            (dev_rx, dev_tx)
        });

        let adapter = Adapter::try_new(
            Box::new(TestTransport(adapter_end)),
            IpAddr::V6(HOST_IP),
            IpAddr::V6(PEER_IP),
        )
        .unwrap();
        let mut handle = adapter.to_async_handle();

        let mut s = handle.connect(PEER_PORT).await.unwrap();
        s.write_all(b"request-payload").await.unwrap();
        s.shutdown().await.unwrap();
        drop(s);
        let _ = dropped_tx.send(());

        let _transport = peer.await.unwrap();
        handle.close().await.unwrap();
    }

    /// Cursor-based `StreamHandle::poll_read` edge cases:
    /// - `buf.remaining() == 0` on empty buffer, mid-chunk, and post-EOF never
    ///   corrupts cursor state or consumes channel events;
    /// - 1-byte stepping across a full 16 KiB chunk drains cleanly, resets
    ///   `read_cursor` / `read_buffer`, and surfaces trailing clean `Eof`;
    /// - Multi-chunk mixed-size stepping across 32 KiB followed by abrupt
    ///   transport drop surfaces `AdapterClosedError` (never false EOF);
    /// - Exact-fit buffer read leaves `read_buffer` empty and `read_cursor == 0`.
    #[tokio::test]
    async fn stream_handle_read_cursor_edge_cases_zero_buf_byte_stepping_eof_and_adapter_closed() {
        // Subcase 1: `buf.remaining() == 0` + 1-byte stepping across 16 KiB + clean EOF.
        {
            const LEN: usize = 16 * 1024;
            let expected: Vec<u8> = (0..LEN).map(|i| ((i * 31 + 7) & 0xFF) as u8).collect();
            let send_data = expected.clone();

            let (adapter_end, test_end) = tokio::io::duplex(1 << 18);
            let (mut dev_rx, mut dev_tx) = tokio::io::split(test_end);
            let peer = tokio::spawn(async move {
                let syn = read_pkt(&mut dev_rx).await;
                let hp = syn.source_port;
                let ack = syn.sequence_number.wrapping_add(1);
                dev_tx
                    .write_all(&peer_ipv6_pkt(
                        hp,
                        PEER_ISN,
                        ack,
                        TcpFlags {
                            syn: true,
                            ack: true,
                            ..Default::default()
                        },
                        &[],
                    ))
                    .await
                    .unwrap();
                let _hs_ack = read_pkt(&mut dev_rx).await;

                // Send 16 KiB in 1024-byte segments followed by peer FIN.
                let mut seq = PEER_DATA_ISN;
                for chunk in send_data.chunks(1024) {
                    dev_tx
                        .write_all(&peer_ipv6_pkt(
                            hp,
                            seq,
                            ack,
                            TcpFlags {
                                psh: true,
                                ack: true,
                                ..Default::default()
                            },
                            chunk,
                        ))
                        .await
                        .unwrap();
                    seq = seq.wrapping_add(chunk.len() as u32);
                }
                dev_tx
                    .write_all(&peer_ipv6_pkt(
                        hp,
                        seq,
                        ack,
                        TcpFlags {
                            fin: true,
                            ack: true,
                            ..Default::default()
                        },
                        &[],
                    ))
                    .await
                    .unwrap();
                (dev_rx, dev_tx)
            });

            let adapter = Adapter::try_new(
                Box::new(TestTransport(adapter_end)),
                IpAddr::V6(HOST_IP),
                IpAddr::V6(PEER_IP),
            )
            .unwrap();
            let mut handle = adapter.to_async_handle();
            let mut stream = handle.connect(PEER_PORT).await.unwrap();

            // Direct `poll_read` with `buf.remaining() == 0` on an idle stream must
            // return `Poll::Ready(Ok(()))` immediately (never `Poll::Pending`, never
            // consuming channel events or setting `eof`).
            {
                let (a_idle, t_idle) = tokio::io::duplex(4096);
                spawn_fake_device(t_idle, vec![PEER_PORT]);
                let mut idle_h = Adapter::try_new(
                    Box::new(TestTransport(a_idle)),
                    IpAddr::V6(HOST_IP),
                    IpAddr::V6(PEER_IP),
                )
                .unwrap()
                .to_async_handle();
                let mut idle_s = idle_h.connect(PEER_PORT).await.unwrap();
                let waker = futures::task::noop_waker();
                let mut cx = std::task::Context::from_waker(&waker);
                let mut empty = [];
                let mut rb = tokio::io::ReadBuf::new(&mut empty);
                assert!(matches!(
                    Pin::new(&mut idle_s).poll_read(&mut cx, &mut rb),
                    Poll::Ready(Ok(()))
                ));
                assert!(!idle_s.eof);
                assert!(idle_s.read_buffer.is_empty());
                idle_h.close().await.unwrap();
            }

            // Zero-length read before pulling any chunk returns Ok(0) without setting `eof`.
            assert_eq!(stream.read(&mut []).await.unwrap(), 0);
            assert!(!stream.eof);

            // Step through all 16 KiB one byte at a time, interleaving zero-length reads.
            let mut got = Vec::with_capacity(LEN);
            let mut one = [0u8; 1];
            for i in 0..LEN {
                if i == 1 || i == LEN / 2 || i == LEN - 1 {
                    let prev_cursor = stream.read_cursor;
                    assert_eq!(stream.read(&mut []).await.unwrap(), 0);
                    assert_eq!(
                        stream.read_cursor, prev_cursor,
                        "zero-len read must not advance read_cursor"
                    );
                }
                let n = stream.read(&mut one).await.unwrap();
                assert_eq!(n, 1, "unexpected EOF at byte {i}");
                got.push(one[0]);
            }
            assert_eq!(got, expected);
            assert_eq!(
                stream.read_cursor, 0,
                "read_cursor must reset to 0 once cached chunk is exhausted"
            );
            assert!(
                stream.read_buffer.is_empty(),
                "read_buffer must be cleared once cached chunk is exhausted"
            );

            // Trailing clean EOF is observed after draining all 16 KiB.
            let mut tail = [0u8; 16];
            assert_eq!(stream.read(&mut tail).await.unwrap(), 0);
            assert!(stream.eof);
            assert_eq!(stream.read(&mut tail).await.unwrap(), 0);
            assert_eq!(stream.read(&mut []).await.unwrap(), 0);

            let _transport = peer.await.unwrap();
            handle.close().await.unwrap();
        }

        // Subcase 2: 32 KiB mixed-size stepping followed by abrupt transport drop -> AdapterClosedError.
        {
            const LEN: usize = 32 * 1024;
            let expected: Vec<u8> = (0..LEN).map(|i| ((i * 17 + 3) & 0xFF) as u8).collect();
            let send_data = expected.clone();

            let (adapter_end, test_end) = tokio::io::duplex(1 << 18);
            let (mut dev_rx, mut dev_tx) = tokio::io::split(test_end);
            let peer = tokio::spawn(async move {
                let syn = read_pkt(&mut dev_rx).await;
                let hp = syn.source_port;
                let ack = syn.sequence_number.wrapping_add(1);
                dev_tx
                    .write_all(&peer_ipv6_pkt(
                        hp,
                        PEER_ISN,
                        ack,
                        TcpFlags {
                            syn: true,
                            ack: true,
                            ..Default::default()
                        },
                        &[],
                    ))
                    .await
                    .unwrap();
                let _hs_ack = read_pkt(&mut dev_rx).await;

                let mut seq = PEER_DATA_ISN;
                for chunk in send_data.chunks(2048) {
                    dev_tx
                        .write_all(&peer_ipv6_pkt(
                            hp,
                            seq,
                            ack,
                            TcpFlags {
                                psh: true,
                                ack: true,
                                ..Default::default()
                            },
                            chunk,
                        ))
                        .await
                        .unwrap();
                    seq = seq.wrapping_add(chunk.len() as u32);
                }
                // Wait until client ACKs all 32 KiB before dropping the transport abruptly.
                loop {
                    let pkt = read_pkt(&mut dev_rx).await;
                    if pkt.acknowledgment_number == seq {
                        break;
                    }
                }
                // Drop transport without sending peer FIN.
                drop(dev_tx);
                drop(dev_rx);
            });

            let adapter = Adapter::try_new(
                Box::new(TestTransport(adapter_end)),
                IpAddr::V6(HOST_IP),
                IpAddr::V6(PEER_IP),
            )
            .unwrap();
            let mut handle = adapter.to_async_handle();
            let mut stream = handle.connect(PEER_PORT).await.unwrap();
            peer.await.unwrap();

            let steps = [1usize, 3, 17, 1023, 7, 255];
            let mut got = Vec::with_capacity(LEN);
            let mut step_idx = 0usize;
            while got.len() < LEN {
                assert_eq!(stream.read(&mut []).await.unwrap(), 0);
                let sz = steps[step_idx % steps.len()].min(LEN - got.len());
                step_idx += 1;
                let mut tmp = vec![0u8; sz];
                let n = stream.read(&mut tmp).await.unwrap();
                assert!(n > 0);
                got.extend_from_slice(&tmp[..n]);
            }
            assert_eq!(got, expected);
            assert_eq!(stream.read_cursor, 0);
            assert!(stream.read_buffer.is_empty());

            let mut after = [0u8; 16];
            let err = stream.read(&mut after).await.expect_err(
                "abrupt transport drop after cursor drain must fail with AdapterClosedError",
            );
            assert!(
                is_adapter_closed(&err),
                "expected AdapterClosedError after draining cached bytes, got {err:?}"
            );
        }

        // Subcase 3: exact-fit read leaves `read_buffer` empty and `read_cursor == 0`.
        {
            const LEN: usize = 4096;
            let expected: Vec<u8> = (0..LEN).map(|i| (i & 0xFF) as u8).collect();
            let send_data = expected.clone();

            let (adapter_end, test_end) = tokio::io::duplex(1 << 16);
            let (mut dev_rx, mut dev_tx) = tokio::io::split(test_end);
            let peer = tokio::spawn(async move {
                let syn = read_pkt(&mut dev_rx).await;
                let hp = syn.source_port;
                let ack = syn.sequence_number.wrapping_add(1);
                dev_tx
                    .write_all(&peer_ipv6_pkt(
                        hp,
                        PEER_ISN,
                        ack,
                        TcpFlags {
                            syn: true,
                            ack: true,
                            ..Default::default()
                        },
                        &[],
                    ))
                    .await
                    .unwrap();
                let _hs_ack = read_pkt(&mut dev_rx).await;

                dev_tx
                    .write_all(&peer_ipv6_pkt(
                        hp,
                        PEER_DATA_ISN,
                        ack,
                        TcpFlags {
                            psh: true,
                            fin: true,
                            ack: true,
                            ..Default::default()
                        },
                        &send_data,
                    ))
                    .await
                    .unwrap();
                (dev_rx, dev_tx)
            });

            let adapter = Adapter::try_new(
                Box::new(TestTransport(adapter_end)),
                IpAddr::V6(HOST_IP),
                IpAddr::V6(PEER_IP),
            )
            .unwrap();
            let mut handle = adapter.to_async_handle();
            let mut stream = handle.connect(PEER_PORT).await.unwrap();

            let mut buf = vec![0u8; LEN];
            let n = stream.read(&mut buf).await.unwrap();
            assert_eq!(n, LEN);
            assert_eq!(buf, expected);
            assert_eq!(stream.read_cursor, 0);
            assert!(stream.read_buffer.is_empty());
            assert_eq!(stream.read(&mut buf).await.unwrap(), 0);

            let _transport = peer.await.unwrap();
            handle.close().await.unwrap();
        }
    }
}
