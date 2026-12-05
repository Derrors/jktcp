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
//! `select!` loop that races three branches:
//!
//! 1. **Incoming messages**: connect/send/pcap/close requests from callers.
//! 2. **Incoming packets**: reads the next frame from the transport and updates
//!    connection state.
//! 3. **1 ms tick**: calls `write_buffer_flush`, which drains pending writes and
//!    checks for retransmission timeouts.
//!
//! The task exits when the last [`AdapterHandle`] is dropped or when
//! [`AdapterHandle::close`] is called.

use std::{collections::HashMap, net::IpAddr, sync::Mutex, task::Poll};

#[cfg(feature = "pcap")]
use std::path::PathBuf;

use futures::{StreamExt, stream::FuturesUnordered};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    sync::{mpsc, oneshot},
};
use tracing::trace;

use crate::adapter::{ConnectionStatus, UdpDatagram};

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
    /// The connection failed.
    Failed(std::io::ErrorKind),
}

type StreamRecv = mpsc::Receiver<StreamEvent>;
type StreamSend = mpsc::Sender<StreamEvent>;

/// What a caller gets back once its handshake settles: the local port it was
/// assigned, plus the channel its reads will come from.
type ConnectReply = oneshot::Sender<Result<(u16, StreamRecv), std::io::Error>>;

enum HandleMessage {
    /// Returns the host port
    ConnectToPort {
        target: u16,
        res: ConnectReply,
    },
    Close {
        host_port: u16,
    },
    Send {
        host_port: u16,
        data: Vec<u8>,
        res: oneshot::Sender<Result<(), std::io::Error>>,
    },
    BindUdp {
        port: u16,
        res: oneshot::Sender<(u16, mpsc::UnboundedReceiver<UdpDatagram>)>,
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
    Die,
}

/// Hand newly received bytes to each connection's reader, and retire the ones
/// that have ended, telling the reader why.
/// Returns true if the driver must come back and try again: either a terminal
/// event could not be handed over, or a reader's channel was full while the
/// adapter still held data for it.
///
/// The second case matters as much as the first. A reader draining its channel
/// does not wake the driver, so without this the loop parks with a full
/// receive buffer and a shut window, and nothing moves until the peer's
/// persist timer happens to probe.
async fn deliver(
    adapter: &mut crate::adapter::Adapter,
    handles: &mut HashMap<u16, StreamSend>,
) -> bool {
    let mut blocked = false;
    let mut dead = Vec::new();
    for (&hp, tx) in handles.iter() {
        // Hand over only what the channel will take. Whatever is left stays in
        // the adapter's receive buffer deliberately: holding it there is what
        // shrinks the window we advertise and slows the peer down.
        while tx.capacity() > 0 {
            match adapter.uncache(DELIVER_CHUNK, hp) {
                Ok(buf) if buf.is_empty() => break,
                Ok(buf) => {
                    if tx.try_send(StreamEvent::Data(buf)).is_err() {
                        dead.push(hp);
                        break;
                    }
                }
                Err(_) => {
                    dead.push(hp);
                    break;
                }
            }
        }
        // Still holding data this reader has not taken: keep ticking so it is
        // handed over (and the window reopened) as soon as it catches up.
        if adapter.has_buffered(hp) {
            blocked = true;
        }
    }
    for hp in dead {
        handles.remove(&hp);
        let _ = adapter.close(hp).await;
    }

    // Terminal conditions travel as values, so a failure can never be
    // mistaken for an EOF. If the channel is momentarily full the handle stays
    // put and is retried next pass rather than being dropped, which would turn
    // a connection error into a silent end-of-stream for a slow reader.
    let mut to_close = Vec::new();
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
            Ok(()) | Err(mpsc::error::TrySendError::Closed(_)) => to_close.push(hp),
            Err(mpsc::error::TrySendError::Full(_)) => blocked = true,
        }
    }
    for hp in to_close {
        handles.remove(&hp);
        // Best-effort close. For RST this just tidies state on our side
        let _ = adapter.close(hp).await;
    }
    blocked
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
        let (tx, mut rx) = mpsc::unbounded_channel::<HandleMessage>();
        crate::spawn(async move {
            let mut handles: HashMap<u16, StreamSend> = HashMap::new();
            let mut udp_handles: HashMap<u16, mpsc::UnboundedSender<UdpDatagram>> = HashMap::new();
            // Callers waiting on a handshake, keyed by the local port
            // `begin_connect` assigned them. Handshakes progress in the loop
            // below rather than inside the message branch, so a connect to a
            // dead port no longer stalls every other stream on the tunnel.
            let mut awaiting_connect: HashMap<u16, ConnectReply> = HashMap::new();

            // Set when `deliver` could not pass a terminal event on. The
            // driver has to keep ticking until it lands: otherwise the loop
            // parks on the transport read, the reader drains the channel, and
            // nothing ever comes back to tell it the connection ended.
            let mut deliver_blocked = false;

            loop {
                let has_pending_work = adapter.has_pending_work() || deliver_blocked;
                let connect_deadline = adapter.next_connect_deadline();

                tokio::select! {
                    // check for messages for us
                    msg = rx.recv() => {
                        match msg {
                            Some(m) => match m {
                                HandleMessage::ConnectToPort { target, res } => {
                                    // Returns as soon as the SYN is queued.
                                    match adapter.begin_connect(target) {
                                        Ok(hp) => { awaiting_connect.insert(hp, res); }
                                        Err(e) => { res.send(Err(e)).ok(); }
                                    }
                                }
                                HandleMessage::Close { host_port } => {
                                    handles.remove(&host_port);
                                    adapter.close(host_port).await.ok();
                                }
                                HandleMessage::Send {
                                    host_port,
                                    data,
                                    res,
                                } => {
                                    if let Err(e) = adapter.queue_send(&data, host_port) {
                                        res.send(Err(e)).ok();
                                    } else {
                                        let response = adapter.write_buffer_flush().await;
                                        res.send(response).ok();
                                    }
                                }
                                HandleMessage::BindUdp { port, res } => {
                                    let bound = adapter.bind_udp(port);
                                    let (utx, urx) = mpsc::unbounded_channel();
                                    udp_handles.insert(bound, utx);
                                    res.send((bound, urx)).ok();
                                }
                                HandleMessage::UnbindUdp { port } => {
                                    udp_handles.remove(&port);
                                    adapter.unbind_udp(port);
                                }
                                HandleMessage::SendUdp {
                                    source_port,
                                    destination_port,
                                    data,
                                    res,
                                } => {
                                    let r = adapter
                                        .send_udp(source_port, destination_port, &data)
                                        .await;
                                    res.send(r).ok();
                                }
                                #[cfg(feature = "pcap")]
                                HandleMessage::Pcap {
                                    path,
                                    res
                                } => {
                                    res.send(adapter.pcap(path).await).ok();
                                },
                                HandleMessage::Die => {
                                    // Orderly: FIN the live connections and
                                    // get everything queued onto the wire
                                    // before the task goes away.
                                    let _ = adapter.shutdown().await;
                                    break;
                                }
                            },
                            None => {
                                // Last handle dropped; same orderly teardown.
                                let _ = adapter.shutdown().await;
                                break;
                            },
                        }
                    }

                    r = adapter.process_tcp_packet() => {
                        if let Err(e) = r {
                            // propagate error to all streams; close them
                            for (hp, tx) in handles.drain() {
                                // Blocking send is wrong here (the channel may
                                // be full and nobody is reading it any more),
                                // so this is best-effort: a reader that has
                                // fallen this far behind sees the channel close
                                // instead, which is still terminal.
                                let _ = tx.try_send(StreamEvent::Failed(e.kind()));
                                let _ = adapter.close(hp).await;
                            }
                            break;
                        }

                        // Forward any inbound UDP datagrams to their bound port's channel.
                        if !udp_handles.is_empty() {
                            for dg in adapter.udp_drain() {
                                if let Some(tx) = udp_handles.get(&dg.destination_port) {
                                    let _ = tx.send(dg);
                                }
                            }
                        }

                        // An ACK in that packet may have cleared `unacked` for some
                        // connection; flush now instead of waiting up to 1ms for the tick.
                        let _ = adapter.write_buffer_flush().await;
                    }

                    _ = crate::time::sleep(std::time::Duration::from_millis(250)), if has_pending_work => {
                        let _ = adapter.write_buffer_flush().await;
                    }

                    // Wake exactly when the next SYN retransmission or connect
                    // timeout is due, so handshakes make progress even on a
                    // tunnel that is otherwise completely silent.
                    _ = async {
                        match connect_deadline {
                            Some(d) => crate::time::sleep_until(d).await,
                            // Unreachable: the branch is disabled in that case.
                            None => std::future::pending().await,
                        }
                    }, if connect_deadline.is_some() => {}
                }

                // Hand finished handshakes back to their callers. Done after
                // every branch, since a SYN-ACK may have arrived in the packet
                // branch and timeouts are driven by the timer branch.
                for outcome in adapter.poll_connects().await {
                    let Some(res) = awaiting_connect.remove(&outcome.host_port) else {
                        continue;
                    };
                    match outcome.result {
                        Ok(()) => {
                            let (ptx, prx) = mpsc::channel(STREAM_CHANNEL_DEPTH);
                            if res.send(Ok((outcome.host_port, prx))).is_err() {
                                // The caller gave up while we were handshaking.
                                // Close it instead of leaving an established
                                // connection that nobody will ever read, write,
                                // or drop.
                                trace!("connect on hp={} abandoned by caller", outcome.host_port);
                                let _ = adapter.close(outcome.host_port).await;
                            } else {
                                handles.insert(outcome.host_port, ptx);
                            }
                        }
                        Err(e) => {
                            res.send(Err(e)).ok();
                        }
                    }
                }

                deliver_blocked = deliver(&mut adapter, &mut handles).await;
                // Readers may have just freed space; if a peer was stalled on
                // a zero window, tell it now rather than making it probe.
                let _ = adapter.send_window_updates().await;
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

    /// Bind a local UDP port for connectionless send/receive. Pass 0 to let
    /// the stack choose a free port (returned in [`UdpSocketHandle::local_port`]).
    pub async fn bind_udp(&self, port: u16) -> Result<UdpSocketHandle, std::io::Error> {
        let (res_tx, res_rx) = oneshot::channel();
        if self
            .sender
            .send(HandleMessage::BindUdp { port, res: res_tx })
            .is_err()
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::NetworkUnreachable,
                "adapter closed",
            ));
        }
        match res_rx.await {
            Ok((local_port, recv_channel)) => Ok(UdpSocketHandle {
                local_port,
                recv_channel: tokio::sync::Mutex::new(recv_channel),
                send_channel: self.sender.clone(),
            }),
            Err(_) => Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "adapter closed",
            )),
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
            return Err(std::io::Error::new(
                std::io::ErrorKind::NetworkUnreachable,
                "adapter closed",
            ));
        }

        // No timeout here on purpose. The adapter owns the connect deadline
        // (`Adapter::set_connect_timeout`, 10s by default) and always answers
        // — with `TimedOut` if the peer never does. A second, shorter deadline
        // at this layer used to fire at 8s while the handshake was still in
        // flight, so a SYN-ACK arriving at 9s established a connection that no
        // `StreamHandle` owned and nothing ever closed.
        match res_rx.await {
            Ok(r) => {
                let (host_port, recv_channel) = r?;
                Ok(StreamHandle {
                    host_port,
                    recv_channel: Mutex::new(recv_channel),
                    send_channel: self.sender.clone(),
                    read_buffer: Vec::new(),
                    pending_writes: FuturesUnordered::new(),
                })
            }
            Err(_) => Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "adapter closed",
            )),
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
            return Err(std::io::Error::new(
                std::io::ErrorKind::NetworkUnreachable,
                "adapter closed",
            ));
        }

        match res_rx.await {
            Ok(r) => r,
            Err(_) => Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "adapter closed",
            )),
        }
    }

    pub async fn close(&mut self) -> Result<(), std::io::Error> {
        if self.sender.send(HandleMessage::Die).is_err() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::NetworkUnreachable,
                "adapter closed",
            ));
        }
        Ok(())
    }
}

/// A `Send + Sync + 'static` stream produced by [`AdapterHandle::connect`].
///
/// Implements [`tokio::io::AsyncRead`] and [`tokio::io::AsyncWrite`], so it can
/// be used anywhere a Tokio I/O stream is expected.
///
/// Dropping this handle automatically sends a `Close` message to the background
/// task, which sends a TCP FIN and cleans up connection state.
#[derive(Debug)]
pub struct StreamHandle {
    host_port: u16,
    // Mutex only exists to satisfy the `Sync` bound on `ReadWrite`; this is the
    // sole owner of the receiver, so it should never actually contend.
    recv_channel: Mutex<StreamRecv>,
    send_channel: mpsc::UnboundedSender<HandleMessage>,

    read_buffer: Vec<u8>,
    pending_writes: FuturesUnordered<oneshot::Receiver<Result<(), std::io::Error>>>,
}

impl StreamHandle {
    pub fn close(&mut self) {
        let _ = self.send_channel.send(HandleMessage::Close {
            host_port: self.host_port,
        });
    }
}

impl AsyncRead for StreamHandle {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        // 1) Serve from cache first.
        if !self.read_buffer.is_empty() {
            let n = buf.remaining().min(self.read_buffer.len());
            buf.put_slice(&self.read_buffer[..n]);
            self.read_buffer.drain(..n); // fewer allocs than to_vec + reassign
            return Poll::Ready(Ok(()));
        }

        // 2) Poll the channel directly; this registers the waker on Empty.
        let mut lock = self
            .recv_channel
            .lock()
            .expect("somehow the mutex was poisoned");
        // this should always return, since we're the only owner of the mutex. The mutex is only
        // used to satisfy the `Send` bounds of ReadWrite.
        let mut extend_slice = Vec::new();
        let res = match lock.poll_recv(cx) {
            Poll::Pending => Poll::Pending,

            // The driver is gone without having said why. Nothing more will
            // ever arrive, so this is end-of-stream; a connection that
            // *failed* says so with `Failed`, which is handled below.
            // Reporting `BrokenPipe` here made every normal end-of-stream look
            // like a transport fault to callers.
            Poll::Ready(None) => Poll::Ready(Ok(())),

            // Got a chunk: copy what fits; cache the tail.
            Poll::Ready(Some(StreamEvent::Data(data))) => {
                let n = buf.remaining().min(data.len());
                buf.put_slice(&data[..n]);
                if n < data.len() {
                    extend_slice = data[n..].to_vec();
                }
                Poll::Ready(Ok(()))
            }

            // Tokio spells end-of-stream as a successful read of zero bytes.
            Poll::Ready(Some(StreamEvent::Eof)) => Poll::Ready(Ok(())),

            Poll::Ready(Some(StreamEvent::Failed(kind))) => {
                Poll::Ready(Err(std::io::Error::from(kind)))
            }
        };
        std::mem::drop(lock);
        self.read_buffer.extend(extend_slice);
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

        // Reap writes the driver has finished with, surfacing any failure, and
        // register our waker on the rest.
        while let Poll::Ready(Some(done)) = self.pending_writes.poll_next_unpin(cx) {
            match done {
                Ok(Ok(())) => {}
                Ok(Err(e)) => return Poll::Ready(Err(e)),
                Err(_canceled) => {
                    return Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::BrokenPipe,
                        "channel closed",
                    )));
                }
            }
        }

        // Make the caller wait once too much is outstanding. Without this,
        // `poll_write` always claimed success immediately, so a writer that
        // never flushed grew both `pending_writes` here and the adapter's
        // `write_buffer` without bound.
        if self.pending_writes.len() >= MAX_PENDING_WRITES {
            return Poll::Pending;
        }

        let (tx, rx) = oneshot::channel();
        self.send_channel
            .send(HandleMessage::Send {
                host_port: self.host_port,
                data: buf.to_vec(),
                res: tx,
            })
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::BrokenPipe, "channel closed"))?;
        self.pending_writes.push(rx);
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> Poll<Result<(), std::io::Error>> {
        while let Poll::Ready(maybe) = self.pending_writes.poll_next_unpin(cx) {
            match maybe {
                Some(Ok(Ok(()))) => {}
                Some(Ok(Err(e))) => return Poll::Ready(Err(e)),
                Some(Err(_canceled)) => {
                    return Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::BrokenPipe,
                        "channel closed",
                    )));
                }
                None => break, // nothing pending
            }
        }
        if self.pending_writes.is_empty() {
            Poll::Ready(Ok(()))
        } else {
            Poll::Pending
        }
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), std::io::Error>> {
        // Just a drop will close the channel, which will trigger a close
        std::task::Poll::Ready(Ok(()))
    }
}

impl Drop for StreamHandle {
    fn drop(&mut self) {
        let _ = self.send_channel.send(HandleMessage::Close {
            host_port: self.host_port,
        });
    }
}

/// A bound UDP port on the userspace stack. Connectionless: [`recv`] yields
/// whole datagrams and [`send_to`] sends to a peer port. Dropping it unbinds
/// the port.
#[derive(Debug)]
pub struct UdpSocketHandle {
    local_port: u16,
    // Mutex only to satisfy `Sync`; this is the sole owner of the receiver.
    recv_channel: tokio::sync::Mutex<mpsc::UnboundedReceiver<UdpDatagram>>,
    send_channel: mpsc::UnboundedSender<HandleMessage>,
}

impl UdpSocketHandle {
    /// The local port datagrams are received on (and the source port of sends).
    pub fn local_port(&self) -> u16 {
        self.local_port
    }

    /// Await the next inbound datagram. Returns `BrokenPipe` if the stack closed.
    pub async fn recv(&self) -> Result<UdpDatagram, std::io::Error> {
        let mut lock = self.recv_channel.lock().await;
        match lock.recv().await {
            Some(dg) => Ok(dg),
            None => Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "adapter closed",
            )),
        }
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
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::BrokenPipe, "adapter closed"))?;
        match res_rx.await {
            Ok(r) => r,
            Err(_) => Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "adapter closed",
            )),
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
}
