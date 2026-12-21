// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! UDP/TCP Ethernet frame transport for the OpenVMM network backend.

use anyhow::Context as _;
use async_trait::async_trait;
use futures::AsyncRead;
use futures::AsyncWrite;
use inspect::InspectMut;
use mesh::MeshPayload;
use net_backend::BufferAccess;
use net_backend::Endpoint;
use net_backend::Queue;
use net_backend::QueueConfig;
use net_backend::RssConfig;
use net_backend::RxId;
use net_backend::RxMetadata;
use net_backend::TxError;
use net_backend::TxId;
use net_backend::TxSegment;
use net_backend::linearize;
use net_backend::next_packet;
use pal_async::driver::Driver;
use pal_async::socket::PolledSocket;
use parking_lot::Mutex;
use socket2::{Domain, Protocol, Socket, Type};
use std::collections::HashMap;
use std::collections::VecDeque;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::OnceLock;
use std::task::Context;
use std::task::Poll;

#[derive(Clone, Debug, PartialEq, MeshPayload)]
pub enum SocketMode {
    Udp,
    TcpConnect,
    TcpListen,
}

static REGISTERED_ENDPOINTS: OnceLock<Mutex<HashMap<String, SocketEndpoint>>> = OnceLock::new();

fn registered_endpoints() -> &'static Mutex<HashMap<String, SocketEndpoint>> {
    REGISTERED_ENDPOINTS.get_or_init(|| Mutex::new(HashMap::new()))
}

#[derive(Default)]
pub(crate) struct SocketRegistrationGuard(Vec<String>);

impl SocketRegistrationGuard {
    pub(crate) fn register(&mut self, endpoint: SocketEndpoint) -> (String, SocketAddr) {
        let local = endpoint.local_addr();
        let id = uuid::Uuid::new_v4().to_string();
        registered_endpoints().lock().insert(id.clone(), endpoint);
        self.0.push(id.clone());
        (id, local)
    }
}

impl Drop for SocketRegistrationGuard {
    fn drop(&mut self) {
        let mut endpoints = registered_endpoints().lock();
        for id in &self.0 {
            endpoints.remove(id);
        }
    }
}

pub(crate) fn take_registered_endpoint(id: &str) -> anyhow::Result<SocketEndpoint> {
    registered_endpoints()
        .lock()
        .remove(id)
        .ok_or_else(|| anyhow::anyhow!("socket endpoint {id} was not registered"))
}

pub struct SocketEndpoint {
    mode: SocketMode,
    local: SocketAddr,
    remote: Option<SocketAddr>,
    prepared_socket: Mutex<Option<Socket>>,
}

impl SocketEndpoint {
    pub fn new(
        mode: SocketMode,
        local: SocketAddr,
        remote: Option<SocketAddr>,
    ) -> anyhow::Result<Self> {
        let mut local = local;
        let prepared_socket = match &mode {
            SocketMode::Udp => {
                let socket = frame_socket(local, Type::DGRAM, Protocol::UDP)?;
                socket.bind(&local.into())?;
                socket.connect(
                    &remote
                        .ok_or_else(|| {
                            anyhow::anyhow!("UDP socket endpoint requires a remote address")
                        })?
                        .into(),
                )?;
                local = socket_local_addr(&socket)?;
                Some(socket)
            }
            SocketMode::TcpListen => {
                let socket = frame_socket(local, Type::STREAM, Protocol::TCP)?;
                socket.set_reuse_address(true)?;
                socket.bind(&local.into())?;
                socket.listen(1)?;
                local = socket_local_addr(&socket)?;
                Some(socket)
            }
            SocketMode::TcpConnect => {
                anyhow::ensure!(
                    remote.is_some(),
                    "TCP client endpoint requires a remote address"
                );
                None
            }
        };

        Ok(Self {
            mode,
            local,
            remote,
            prepared_socket: Mutex::new(prepared_socket),
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local
    }

    fn take_prepared_socket(&self) -> anyhow::Result<Socket> {
        let mut guard = self.prepared_socket.lock();
        if let Some(socket) = guard.as_ref()
            && let Ok(cloned) = socket.try_clone()
        {
            return Ok(cloned);
        }
        guard.take().ok_or_else(|| {
            anyhow::anyhow!(
                "prepared {:?} socket endpoint for {} was already consumed",
                self.mode,
                self.local
            )
        })
    }
}

/// Buffer size that the exe-unit requests for its frame endpoints. Default
/// UDP buffers of about 200 KiB hold only a few 64 KiB INET frames, so a burst
/// from the exe-unit would be dropped. The OS may cap the request, on Linux at
/// `net.core.rmem_max`/`wmem_max`.
const SOCKET_BUFFER_SIZE: usize = 2 * 1024 * 1024;
const MAX_FRAME_SIZE: usize = 65535;
const MAX_TX_QUEUE_FRAMES: usize = 256;

fn frame_socket(address: SocketAddr, kind: Type, protocol: Protocol) -> io::Result<Socket> {
    let socket = Socket::new(domain(address), kind, Some(protocol))?;
    socket.set_recv_buffer_size(SOCKET_BUFFER_SIZE)?;
    socket.set_send_buffer_size(SOCKET_BUFFER_SIZE)?;
    Ok(socket)
}

fn socket_local_addr(socket: &Socket) -> io::Result<SocketAddr> {
    socket
        .local_addr()?
        .as_socket()
        .ok_or_else(|| io::Error::new(io::ErrorKind::AddrNotAvailable, "expected IP socket"))
}

fn domain(address: SocketAddr) -> Domain {
    if address.is_ipv4() {
        Domain::IPV4
    } else {
        Domain::IPV6
    }
}

impl InspectMut for SocketEndpoint {
    fn inspect_mut(&mut self, req: inspect::Request<'_>) {
        req.respond();
    }
}

#[async_trait]
impl Endpoint for SocketEndpoint {
    fn endpoint_type(&self) -> &'static str {
        "ya-socket"
    }

    async fn get_queues(
        &mut self,
        mut config: Vec<QueueConfig>,
        _rss: Option<&RssConfig<'_>>,
        queues: &mut Vec<Box<dyn Queue>>,
    ) -> anyhow::Result<()> {
        anyhow::ensure!(config.len() == 1, "socket endpoint supports one queue");
        let config = config.pop().unwrap();
        let driver = config.driver;
        let queue = SocketQueue::new(self, driver).await?;
        queues.push(Box::new(queue));
        Ok(())
    }

    async fn stop(&mut self) {}

    fn is_ordered(&self) -> bool {
        true
    }
}

enum Connection {
    Udp(PolledSocket<Socket>),
    Tcp {
        listener: Option<PolledSocket<Socket>>,
        stream: Option<PolledSocket<Socket>>,
    },
}

struct SocketQueue {
    driver: Box<dyn Driver>,
    connection: Connection,
    rx_free: VecDeque<RxId>,
    rx_ready: VecDeque<RxId>,
    tcp_rx: Vec<u8>,
    tx: VecDeque<Vec<u8>>,
    tx_offset: usize,
    buffer: Box<[u8]>,
    oversized: u64,
    tx_queue_full: u64,
}

impl InspectMut for SocketQueue {
    fn inspect_mut(&mut self, req: inspect::Request<'_>) {
        req.respond();
    }
}

impl SocketQueue {
    async fn new(endpoint: &SocketEndpoint, driver: Box<dyn Driver>) -> anyhow::Result<Self> {
        let connection = match &endpoint.mode {
            SocketMode::Udp => {
                let socket = endpoint.take_prepared_socket()?;
                Connection::Udp(PolledSocket::new(driver.as_ref(), socket)?)
            }
            SocketMode::TcpConnect => {
                let remote = endpoint
                    .remote
                    .context("TCP client endpoint requires a remote address")?;
                let socket = frame_socket(remote, Type::STREAM, Protocol::TCP)?;
                let mut socket = PolledSocket::new(driver.as_ref(), socket)?;
                socket.connect(&remote.into()).await?;
                Connection::Tcp {
                    listener: None,
                    stream: Some(socket),
                }
            }
            SocketMode::TcpListen => {
                let socket = endpoint.take_prepared_socket()?;
                Connection::Tcp {
                    listener: Some(PolledSocket::new(driver.as_ref(), socket)?),
                    stream: None,
                }
            }
        };

        Ok(Self {
            driver,
            connection,
            rx_free: VecDeque::new(),
            rx_ready: VecDeque::new(),
            tcp_rx: Vec::new(),
            tx: VecDeque::new(),
            tx_offset: 0,
            buffer: vec![0; MAX_FRAME_SIZE].into_boxed_slice(),
            oversized: 0,
            tx_queue_full: 0,
        })
    }

    /// Drops a frame that does not fit the guest's receive buffer, which
    /// virtio-net would otherwise treat as a fatal device error.
    fn fits(&mut self, pool: &dyn BufferAccess, id: RxId, len: usize) -> bool {
        let capacity = pool.capacity(id) as usize;
        if len <= capacity {
            return true;
        }
        self.oversized += 1;
        if self.oversized.is_power_of_two() {
            log::warn!(
                "dropping {len}-byte network frame larger than the {capacity}-byte guest buffer ({} so far)",
                self.oversized
            );
        }
        false
    }

    fn enqueue_rx(&mut self, pool: &mut dyn BufferAccess) {
        while let Some(&id) = self.rx_free.front() {
            if self.tcp_rx.len() < 4 {
                return;
            }
            let frame_len = u32::from_be_bytes(self.tcp_rx[..4].try_into().unwrap()) as usize;
            if frame_len > self.buffer.len() {
                self.tcp_rx.clear();
                return;
            }
            if self.tcp_rx.len() < 4 + frame_len {
                return;
            }
            let frame = self.tcp_rx[4..4 + frame_len].to_vec();
            self.tcp_rx.drain(..4 + frame_len);
            if !self.fits(pool, id, frame.len()) {
                continue;
            }
            pool.write_packet(
                id,
                &RxMetadata {
                    offset: 0,
                    len: frame.len(),
                    ..Default::default()
                },
                &frame,
            );
            self.rx_free.pop_front();
            self.rx_ready.push_back(id);
        }
    }

    fn poll_tcp_accept(&mut self, cx: &mut Context<'_>) {
        let Connection::Tcp {
            listener: Some(listener),
            stream,
        } = &mut self.connection
        else {
            return;
        };
        if stream.is_some() {
            return;
        }
        match listener.poll_accept(cx) {
            Poll::Ready(Ok((socket, _))) => match PolledSocket::new(self.driver.as_ref(), socket) {
                Ok(socket) => *stream = Some(socket),
                Err(error) => log::warn!("failed to poll accepted network socket: {error}"),
            },
            Poll::Ready(Err(error)) => log::warn!("failed to accept network socket: {error}"),
            Poll::Pending => {}
        }
    }

    fn poll_tx(&mut self, cx: &mut Context<'_>) {
        match &mut self.connection {
            Connection::Udp(socket) => {
                while let Some(packet) = self.tx.front() {
                    match Pin::new(&mut *socket).poll_write(cx, packet) {
                        Poll::Ready(Ok(n)) if n == packet.len() => {
                            self.tx.pop_front();
                        }
                        Poll::Ready(Ok(_)) => {
                            self.tx.pop_front();
                        }
                        Poll::Ready(Err(error)) if error.kind() == io::ErrorKind::WouldBlock => {
                            break;
                        }
                        Poll::Ready(Err(error)) => {
                            log::warn!("UDP frame send failed: {error}");
                            self.tx.pop_front();
                        }
                        Poll::Pending => break,
                    }
                }
            }
            Connection::Tcp { stream, .. } => {
                let stream_slot = stream;
                let Some(stream) = stream_slot.as_mut() else {
                    self.tx.clear();
                    self.tx_offset = 0;
                    return;
                };
                while let Some(packet) = self.tx.front() {
                    match Pin::new(&mut *stream).poll_write(cx, &packet[self.tx_offset..]) {
                        Poll::Ready(Ok(0)) => {
                            *stream_slot = None;
                            self.tx.clear();
                            self.tx_offset = 0;
                            break;
                        }
                        Poll::Ready(Ok(n)) => {
                            self.tx_offset += n;
                            if self.tx_offset == packet.len() {
                                self.tx.pop_front();
                                self.tx_offset = 0;
                            }
                        }
                        Poll::Ready(Err(error)) if error.kind() == io::ErrorKind::WouldBlock => {
                            break;
                        }
                        Poll::Ready(Err(error)) => {
                            log::warn!("TCP frame send failed: {error}");
                            *stream_slot = None;
                            self.tx.clear();
                            self.tx_offset = 0;
                            break;
                        }
                        Poll::Pending => break,
                    }
                }
            }
        }
    }
}

impl Queue for SocketQueue {
    fn poll_ready(&mut self, cx: &mut Context<'_>, pool: &mut dyn BufferAccess) -> Poll<()> {
        self.poll_tcp_accept(cx);
        self.poll_tx(cx);
        // A failed send may have closed the active stream; arrange another
        // accept before returning Pending so the listener can wake us.
        self.poll_tcp_accept(cx);
        if !self.rx_ready.is_empty() {
            return Poll::Ready(());
        }

        self.enqueue_rx(pool);
        while !self.rx_free.is_empty() && self.rx_ready.is_empty() {
            let read = match &mut self.connection {
                Connection::Udp(socket) => Pin::new(socket).poll_read(cx, &mut self.buffer),
                Connection::Tcp { stream, .. } => {
                    let stream_slot = stream;
                    let Some(stream) = stream_slot.as_mut() else {
                        break;
                    };
                    match Pin::new(stream).poll_read(cx, &mut self.buffer) {
                        Poll::Ready(Ok(0)) => {
                            *stream_slot = None;
                            self.tcp_rx.clear();
                            break;
                        }
                        result => result,
                    }
                }
            };

            match read {
                Poll::Ready(Ok(0)) => {
                    // The active TCP stream may have ended. Re-arm the listener
                    // for a later peer before yielding to the network device.
                    self.poll_tcp_accept(cx);
                }
                Poll::Ready(Ok(len)) => match &mut self.connection {
                    Connection::Udp(_) => {
                        let id = *self.rx_free.front().unwrap();
                        if !self.fits(pool, id, len) {
                            continue;
                        }
                        self.rx_free.pop_front();
                        pool.write_packet(
                            id,
                            &RxMetadata {
                                offset: 0,
                                len,
                                ..Default::default()
                            },
                            &self.buffer[..len],
                        );
                        self.rx_ready.push_back(id);
                    }
                    Connection::Tcp { .. } => {
                        self.tcp_rx.extend_from_slice(&self.buffer[..len]);
                        self.enqueue_rx(pool);
                    }
                },
                Poll::Ready(Err(error)) if error.kind() == io::ErrorKind::WouldBlock => break,
                Poll::Ready(Err(error)) => {
                    log::warn!("network frame receive failed: {error}");
                    break;
                }
                Poll::Pending => break,
            }
            if !self.rx_ready.is_empty() {
                break;
            }
        }

        if self.rx_ready.is_empty() {
            Poll::Pending
        } else {
            Poll::Ready(())
        }
    }

    fn rx_avail(&mut self, _pool: &mut dyn BufferAccess, done: &[RxId]) {
        self.rx_free.extend(done);
    }

    fn rx_poll(
        &mut self,
        _pool: &mut dyn BufferAccess,
        packets: &mut [RxId],
    ) -> anyhow::Result<usize> {
        let count = packets.len().min(self.rx_ready.len());
        for (out, id) in packets[..count]
            .iter_mut()
            .zip(self.rx_ready.drain(..count))
        {
            *out = id;
        }
        Ok(count)
    }

    fn tx_avail(
        &mut self,
        pool: &mut dyn BufferAccess,
        mut segments: &[TxSegment],
    ) -> anyhow::Result<(bool, usize)> {
        let count = segments.len();
        while !segments.is_empty() {
            let (metadata, packet_segments, rest) = next_packet(segments);
            let total_len: usize = packet_segments.iter().map(|s| s.len as usize).sum();
            if metadata.len as usize != total_len || total_len > self.buffer.len() {
                self.oversized += 1;
                if self.oversized.is_power_of_two() {
                    log::warn!(
                        "dropping {total_len}-byte TX network frame larger than the {}-byte transport limit ({} so far)",
                        self.buffer.len(),
                        self.oversized
                    );
                }
                segments = rest;
                continue;
            }
            if self.tx.len() >= MAX_TX_QUEUE_FRAMES {
                self.tx_queue_full += 1;
                if self.tx_queue_full.is_power_of_two() {
                    log::warn!(
                        "dropping TX network frame: {MAX_TX_QUEUE_FRAMES} frames already queued ({} so far)",
                        self.tx_queue_full
                    );
                }
                segments = rest;
                continue;
            }
            let packet = linearize(pool, &mut segments)?;
            match &self.connection {
                Connection::Udp(_) => self.tx.push_back(packet),
                Connection::Tcp { .. } => {
                    let len = u32::try_from(packet.len())?;
                    let mut framed = Vec::with_capacity(4 + packet.len());
                    framed.extend_from_slice(&len.to_be_bytes());
                    framed.extend_from_slice(&packet);
                    self.tx.push_back(framed);
                }
            }
        }
        Ok((true, count))
    }

    fn tx_poll(
        &mut self,
        _pool: &mut dyn BufferAccess,
        _done: &mut [TxId],
    ) -> Result<usize, TxError> {
        Ok(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pal_async::{DefaultDriver, async_test};

    #[test]
    fn tcp_endpoint_construction_defers_connect() {
        // Port zero cannot accept a connection. Construction must still succeed:
        // only the asynchronous queue setup may attempt network I/O.
        let endpoint = SocketEndpoint::new(
            SocketMode::TcpConnect,
            "127.0.0.1:0".parse().unwrap(),
            Some("127.0.0.1:0".parse().unwrap()),
        )
        .unwrap();
        assert!(endpoint.prepared_socket.lock().is_none());
    }

    struct Buffers {
        mem: guestmem::GuestMemory,
        written: Vec<(u32, usize)>,
    }
    const CAPACITY: u32 = 1514;
    impl BufferAccess for Buffers {
        fn guest_memory(&self) -> &guestmem::GuestMemory {
            &self.mem
        }
        fn write_data(&mut self, id: RxId, data: &[u8]) {
            self.written.push((id.0, data.len()));
        }
        fn push_guest_addresses(&self, _: RxId, _: &mut Vec<net_backend::RxBufferSegment>) {}
        fn capacity(&self, _: RxId) -> u32 {
            CAPACITY
        }
        fn write_header(&mut self, _: RxId, metadata: &RxMetadata) {
            // virtio-net asserts this; a violation is a fatal device error.
            assert!(metadata.len <= CAPACITY as usize);
        }
    }

    #[async_test]
    async fn frames_larger_than_the_guest_buffer_are_dropped(driver: DefaultDriver) {
        let peer = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let endpoint = SocketEndpoint::new(
            SocketMode::Udp,
            "127.0.0.1:0".parse().unwrap(),
            Some(peer.local_addr().unwrap()),
        )
        .unwrap();
        peer.connect(endpoint.local_addr()).unwrap();
        let mut queue = SocketQueue::new(&endpoint, Box::new(driver)).await.unwrap();
        let mut pool = Buffers {
            mem: guestmem::GuestMemory::empty(),
            written: Vec::new(),
        };
        queue.rx_avail(&mut pool, &[RxId(0), RxId(1)]);
        peer.send(&[1; 2000]).unwrap();
        peer.send(&[2; 100]).unwrap();
        std::future::poll_fn(|cx| queue.poll_ready(cx, &mut pool)).await;
        let mut ready = [RxId(9); 2];
        assert_eq!(queue.rx_poll(&mut pool, &mut ready).unwrap(), 1);
        assert_eq!(pool.written, [(0, 100)]);
        // Length-prefixed TCP frames are skipped the same way.
        for len in [2000u32, 60] {
            queue.tcp_rx.extend_from_slice(&len.to_be_bytes());
            queue.tcp_rx.extend(std::iter::repeat_n(3, len as usize));
        }
        queue.enqueue_rx(&mut pool);
        assert_eq!(pool.written, [(0, 100), (1, 60)]);
        assert!(queue.tcp_rx.is_empty());
        assert_eq!(queue.oversized, 2);
    }

    #[async_test]
    async fn oversized_tx_frames_and_excess_queue_depth_are_bounded(driver: DefaultDriver) {
        use net_backend::{TxMetadata, TxSegmentType};

        let peer = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let endpoint = SocketEndpoint::new(
            SocketMode::Udp,
            "127.0.0.1:0".parse().unwrap(),
            Some(peer.local_addr().unwrap()),
        )
        .unwrap();
        let mut queue = SocketQueue::new(&endpoint, Box::new(driver)).await.unwrap();
        let mut pool = Buffers {
            mem: guestmem::GuestMemory::allocate(4096),
            written: Vec::new(),
        };

        // Oversized TX frame (larger than MAX_FRAME_SIZE) is dropped before linearize().
        let oversized_len = (MAX_FRAME_SIZE + 1) as u32;
        let oversized_seg = [TxSegment {
            ty: TxSegmentType::Head(TxMetadata {
                id: TxId(0),
                segment_count: 1,
                len: oversized_len,
                ..Default::default()
            }),
            gpa: 0,
            len: oversized_len,
        }];
        assert_eq!(
            queue.tx_avail(&mut pool, &oversized_seg).unwrap(),
            (true, 1)
        );
        assert!(queue.tx.is_empty());
        assert_eq!(queue.oversized, 1);

        // Flooding TX without draining caps at MAX_TX_QUEUE_FRAMES.
        let valid_seg = [TxSegment {
            ty: TxSegmentType::Head(TxMetadata {
                id: TxId(1),
                segment_count: 1,
                len: 64,
                ..Default::default()
            }),
            gpa: 0,
            len: 64,
        }];
        for _ in 0..(MAX_TX_QUEUE_FRAMES + 32) {
            queue.tx_avail(&mut pool, &valid_seg).unwrap();
        }
        assert_eq!(queue.tx.len(), MAX_TX_QUEUE_FRAMES);
        assert_eq!(queue.tx_queue_full, 32);
    }
}
