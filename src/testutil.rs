//! Shared test scaffolding: an in-memory transport plus packet builders that
//! let a test act as the device on the far side of the tunnel.
//!
//! Lives in its own module (rather than inside `adapter`'s test module) so the
//! `adapter` and `handle` layers can be driven by the same fake peer.

use std::net::{IpAddr, Ipv6Addr};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf};

use crate::packets::{IpParseError, ProtocolNumber, TcpFlags, TcpPacket};

pub const HOST_IP: Ipv6Addr = Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1);
pub const PEER_IP: Ipv6Addr = Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 2);
pub const PEER_PORT: u16 = 80;
/// Peer's initial sequence number.
pub const PEER_ISN: u32 = 5000;
/// Sequence number of the peer's *first data byte*. The peer's SYN consumes one
/// sequence number, so data starts one past the ISN; sending it at `PEER_ISN`
/// instead makes the stack correctly treat the first byte as already-seen and
/// skip it.
pub const PEER_DATA_ISN: u32 = PEER_ISN + 1;

// ---------------------------------------------------------------------------
// Test transport
// ---------------------------------------------------------------------------

pub struct TestTransport(pub DuplexStream);

impl std::fmt::Debug for TestTransport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "TestTransport")
    }
}

impl AsyncRead for TestTransport {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.0).poll_read(cx, buf)
    }
}

impl AsyncWrite for TestTransport {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

/// Transport wrapper that counts `poll_write` and `poll_flush` calls so tests
/// can directly assert batching / syscall coalescing rather than inferring it.
pub struct CountingTransport {
    inner: DuplexStream,
    pub writes: Arc<AtomicUsize>,
    pub flushes: Arc<AtomicUsize>,
}

impl CountingTransport {
    pub fn new(inner: DuplexStream) -> (Self, Arc<AtomicUsize>, Arc<AtomicUsize>) {
        let writes = Arc::new(AtomicUsize::new(0));
        let flushes = Arc::new(AtomicUsize::new(0));
        (
            Self {
                inner,
                writes: Arc::clone(&writes),
                flushes: Arc::clone(&flushes),
            },
            writes,
            flushes,
        )
    }
}

impl std::fmt::Debug for CountingTransport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "CountingTransport")
    }
}

impl AsyncRead for CountingTransport {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for CountingTransport {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let r = Pin::new(&mut self.inner).poll_write(cx, buf);
        if matches!(r, Poll::Ready(Ok(n)) if n > 0) {
            self.writes.fetch_add(1, Ordering::Relaxed);
        }
        r
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let r = Pin::new(&mut self.inner).poll_flush(cx);
        if matches!(r, Poll::Ready(Ok(()))) {
            self.flushes.fetch_add(1, Ordering::Relaxed);
        }
        r
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

// ---------------------------------------------------------------------------
// Packet helpers
// ---------------------------------------------------------------------------

/// Build a raw TCP segment (not IP-wrapped) from PEER→adapter.
pub fn tcp_seg(dst_port: u16, seq: u32, ack_num: u32, flags: TcpFlags, payload: &[u8]) -> Vec<u8> {
    tcp_seg_with_opts(dst_port, seq, ack_num, flags, &[], payload)
}

pub fn tcp_seg_with_opts(
    dst_port: u16,
    seq: u32,
    ack_num: u32,
    flags: TcpFlags,
    options: &[u8],
    payload: &[u8],
) -> Vec<u8> {
    tcp_seg_full(
        PEER_PORT,
        dst_port,
        seq,
        ack_num,
        flags,
        u16::MAX - 1,
        options,
        payload,
    )
}

/// Full control over the segment, including source port and advertised window.
#[allow(clippy::too_many_arguments)]
pub fn tcp_seg_full(
    src_port: u16,
    dst_port: u16,
    seq: u32,
    ack_num: u32,
    flags: TcpFlags,
    window: u16,
    options: &[u8],
    payload: &[u8],
) -> Vec<u8> {
    TcpPacket::create(
        IpAddr::V6(PEER_IP),
        IpAddr::V6(HOST_IP),
        src_port,
        dst_port,
        seq,
        ack_num,
        flags,
        window,
        options,
        payload,
    )
}

/// Build an IPv6-wrapped TCP packet from PEER→adapter (for injection into the
/// transport).
pub fn peer_ipv6_pkt(
    dst_port: u16,
    seq: u32,
    ack_num: u32,
    flags: TcpFlags,
    payload: &[u8],
) -> Vec<u8> {
    let tcp = tcp_seg(dst_port, seq, ack_num, flags, payload);
    crate::packets::Ipv6Packet::create(PEER_IP, HOST_IP, ProtocolNumber::Tcp, 255, &tcp)
}

/// Same, but from an arbitrary source port — used when the test runs more than
/// one connection against the adapter at once.
pub fn peer_ipv6_pkt_from(
    src_port: u16,
    dst_port: u16,
    seq: u32,
    ack_num: u32,
    flags: TcpFlags,
    payload: &[u8],
) -> Vec<u8> {
    let tcp = tcp_seg_full(
        src_port,
        dst_port,
        seq,
        ack_num,
        flags,
        u16::MAX - 1,
        &[],
        payload,
    );
    crate::packets::Ipv6Packet::create(PEER_IP, HOST_IP, ProtocolNumber::Tcp, 255, &tcp)
}

/// An IPv6-wrapped segment from PEER→adapter advertising a specific receive
/// window — the peer's side of flow control.
pub fn peer_ipv6_pkt_win(
    dst_port: u16,
    seq: u32,
    ack_num: u32,
    flags: TcpFlags,
    window: u16,
    payload: &[u8],
) -> Vec<u8> {
    let tcp = tcp_seg_full(
        PEER_PORT,
        dst_port,
        seq,
        ack_num,
        flags,
        window,
        &[],
        payload,
    );
    crate::packets::Ipv6Packet::create(PEER_IP, HOST_IP, ProtocolNumber::Tcp, 255, &tcp)
}

/// A bare ACK from the peer carrying a given window. Used to open and shut the
/// peer's receive window in flow-control tests.
pub fn peer_ack_win(dst_port: u16, ack_num: u32, window: u16) -> Vec<u8> {
    peer_ipv6_pkt_win(
        dst_port,
        PEER_DATA_ISN,
        ack_num,
        TcpFlags {
            ack: true,
            ..Default::default()
        },
        window,
        &[],
    )
}

/// An IPv6-wrapped, option-carrying segment from PEER→adapter — for testing
/// the SYN-ACK's MSS and window-scale options.
pub fn ipv6_wrap_opts(
    dst_port: u16,
    seq: u32,
    ack_num: u32,
    flags: TcpFlags,
    options: &[u8],
) -> Vec<u8> {
    let tcp = tcp_seg_full(
        PEER_PORT,
        dst_port,
        seq,
        ack_num,
        flags,
        u16::MAX - 1,
        options,
        &[],
    );
    crate::packets::Ipv6Packet::create(PEER_IP, HOST_IP, ProtocolNumber::Tcp, 255, &tcp)
}

/// Read one complete IPv6 packet the adapter wrote to the transport.
pub async fn read_pkt(reader: &mut (impl AsyncRead + Unpin)) -> TcpPacket {
    let mut hdr = [0u8; 40];
    reader.read_exact(&mut hdr).await.unwrap();
    let plen = u16::from_be_bytes([hdr[4], hdr[5]]) as usize;
    let mut rest = vec![0u8; plen];
    reader.read_exact(&mut rest).await.unwrap();
    let mut full = hdr.to_vec();
    full.extend_from_slice(&rest);
    let ip = match crate::packets::Ipv6Packet::parse(&full, &None) {
        IpParseError::Ok { packet, .. } => packet,
        _ => panic!("not a valid IPv6 packet from adapter"),
    };
    TcpPacket::parse(&ip.payload).unwrap()
}

// ---------------------------------------------------------------------------
// Handshake helper
// ---------------------------------------------------------------------------

/// Drive the adapter's `connect` and the test-peer response concurrently.
/// Returns the host port the adapter chose.
pub async fn handshake(
    adapter: &mut crate::adapter::Adapter,
    test_rx: &mut (impl AsyncRead + Unpin),
    test_tx: &mut (impl AsyncWrite + Unpin),
) -> u16 {
    handshake_with_opts(adapter, test_rx, test_tx, &[]).await
}

/// Same as [`handshake`], with custom TCP options on the peer's SYN-ACK (for
/// example, a Window Scale or MSS option).
pub async fn handshake_with_opts(
    adapter: &mut crate::adapter::Adapter,
    test_rx: &mut (impl AsyncRead + Unpin),
    test_tx: &mut (impl AsyncWrite + Unpin),
    syn_ack_opts: &[u8],
) -> u16 {
    let (hp_result, peer_hp) = tokio::join!(adapter.connect(PEER_PORT), async {
        // Read the SYN the adapter sends immediately on connect().
        let syn = read_pkt(test_rx).await;
        assert!(syn.flags.syn, "first packet from adapter should be SYN");
        let hp = syn.source_port;

        // Send SYN-ACK.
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
                syn_ack_opts,
            ))
            .await
            .unwrap();

        // Consume the ACK the adapter sends to complete the handshake.
        let ack = read_pkt(test_rx).await;
        assert!(
            ack.flags.ack,
            "adapter should send ACK to complete handshake"
        );

        hp
    });
    let hp = hp_result.expect("connect failed");
    assert_eq!(hp, peer_hp);
    hp
}
