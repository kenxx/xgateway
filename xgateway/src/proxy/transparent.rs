//! Linux transparent socket plumbing; ancillary buffers are aligned before
//! using libc's CMSG accessors and truncated packets are never forwarded.
#[path = "transparent/buffers.rs"]
mod buffers;
pub use buffers::PacketBuffer;

use crate::resources::{self, Budgeted, FdClass};
use anyhow::{Context, Result, bail};
use socket2::{Domain, Protocol, SockAddr, SockRef, Socket, Type};
use std::{
    collections::HashMap,
    io, mem,
    net::{Ipv4Addr, SocketAddr, SocketAddrV4},
    os::fd::AsRawFd,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tokio::{
    io::unix::AsyncFd,
    net::{TcpListener, TcpStream, UdpSocket},
};

fn set_int(socket: &Socket, option: libc::c_int, value: libc::c_int) -> io::Result<()> {
    // SAFETY: a valid socket and a pointer to one initialized c_int are passed.
    let result = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::SOL_IP,
            option,
            (&value as *const libc::c_int).cast(),
            mem::size_of_val(&value) as libc::socklen_t,
        )
    };
    if result == -1 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

fn socket(bind: SocketAddr, protocol: Protocol, target: Option<u16>) -> Result<Socket> {
    if !bind.is_ipv4() {
        bail!("transparent proxy supports IPv4 only")
    }
    let kind = if protocol == Protocol::TCP {
        Type::STREAM
    } else {
        Type::DGRAM
    };
    let socket = Socket::new(Domain::IPV4, kind, Some(protocol))?;
    socket.set_nonblocking(true)?;
    socket.set_reuse_address(true)?;
    set_int(&socket, libc::IP_TRANSPARENT, 1)
        .context("set IP_TRANSPARENT (CAP_NET_ADMIN required)")?;
    if let Some(target) = target {
        socket
            .set_mark(xgateway_common::group_socket_mark(target))
            .context("set proxy group SO_MARK")?
    }
    if protocol == Protocol::UDP {
        set_int(&socket, libc::IP_RECVORIGDSTADDR, 1)?
    }
    socket
        .bind(&SockAddr::from(bind))
        .with_context(|| format!("bind transparent socket {bind}"))?;
    Ok(socket)
}

pub fn tcp_listener(bind: SocketAddr, target: u16) -> Result<Budgeted<TcpListener>> {
    let permit = resources::global().try_acquire(FdClass::Proxy, 1)?;
    let socket = socket(bind, Protocol::TCP, Some(target))?;
    socket.listen(1024)?;
    Ok(Budgeted::new(TcpListener::from_std(socket.into())?, permit))
}

pub fn original_tcp_destination(stream: &TcpStream, target: u16) -> Result<SocketAddr> {
    let mark = SockRef::from(stream).mark()?;
    if xgateway_common::socket_mark_target(mark) != Some(target) {
        bail!("accepted socket lost its group mark")
    }
    let destination = stream.local_addr()?;
    if !destination.is_ipv4() {
        bail!("unexpected IPv6 TCP destination")
    }
    Ok(destination)
}

pub struct OriginalDatagram {
    pub client: SocketAddr,
    pub destination: SocketAddr,
    pub packet: PacketBuffer,
}
pub struct TransparentUdp {
    io: Budgeted<AsyncFd<std::net::UdpSocket>>,
    scratch: Mutex<Box<[u8; 65_535]>>,
}
impl TransparentUdp {
    pub fn bind(bind: SocketAddr, target: u16) -> Result<Self> {
        let permit = resources::global().try_acquire(FdClass::Proxy, 1)?;
        let datagram: std::net::UdpSocket = socket(bind, Protocol::UDP, Some(target))?.into();
        // SAFETY: this owned socket remains open and unchanged until AsyncFd drops it.
        Ok(Self {
            scratch: Mutex::new(Box::new([0; 65_535])),
            io: Budgeted::new(unsafe { AsyncFd::register(datagram)? }, permit),
        })
    }
    pub async fn recv(&self) -> Result<OriginalDatagram> {
        loop {
            let mut ready = self.io.readable().await?;
            match ready.try_io(|io| {
                let mut scratch = self.scratch.lock().unwrap();
                recv_original(io.get_ref(), scratch.as_mut_slice())
            }) {
                Ok(result) => return result.context("recvmsg original UDP destination"),
                Err(_) => continue,
            }
        }
    }
}

fn decode_address(address: libc::sockaddr_in) -> io::Result<SocketAddr> {
    if address.sin_family != libc::AF_INET as libc::sa_family_t {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "expected IPv4 address",
        ));
    }
    Ok(SocketAddr::V4(SocketAddrV4::new(
        Ipv4Addr::from(address.sin_addr.s_addr.to_ne_bytes()),
        u16::from_be(address.sin_port),
    )))
}

fn recv_original(socket: &std::net::UdpSocket, packet: &mut [u8]) -> io::Result<OriginalDatagram> {
    // usize storage provides alignment suitable for cmsghdr on Linux.
    let mut control = [0usize; 16];
    // SAFETY: all-zero sockaddr_in and msghdr representations are valid before
    // libc populates their fields; buffers outlive recvmsg and pointer traversal.
    let mut address: libc::sockaddr_in = unsafe { mem::zeroed() };
    let mut message: libc::msghdr = unsafe { mem::zeroed() };
    let mut iov = libc::iovec {
        iov_base: packet.as_mut_ptr().cast(),
        iov_len: packet.len(),
    };
    message.msg_name = (&mut address as *mut libc::sockaddr_in).cast();
    message.msg_namelen = mem::size_of_val(&address) as libc::socklen_t;
    message.msg_iov = &mut iov;
    message.msg_iovlen = 1;
    message.msg_control = control.as_mut_ptr().cast();
    message.msg_controllen = mem::size_of_val(&control);
    let length = unsafe { libc::recvmsg(socket.as_raw_fd(), &mut message, libc::MSG_DONTWAIT) };
    if length == -1 {
        return Err(io::Error::last_os_error());
    }
    if message.msg_flags & (libc::MSG_TRUNC | libc::MSG_CTRUNC) != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "truncated original-destination datagram",
        ));
    }
    let mut destination = None;
    // SAFETY: kernel filled the aligned control buffer and its returned length
    // never exceeds the supplied allocation; read_unaligned handles payloads.
    unsafe {
        let mut header = libc::CMSG_FIRSTHDR(&message);
        while !header.is_null() {
            if (*header).cmsg_level == libc::SOL_IP && (*header).cmsg_type == libc::IP_ORIGDSTADDR {
                if (*header).cmsg_len
                    < libc::CMSG_LEN(mem::size_of::<libc::sockaddr_in>() as u32) as usize
                {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "short original destination control message",
                    ));
                }
                destination = Some(decode_address(std::ptr::read_unaligned(
                    libc::CMSG_DATA(header).cast::<libc::sockaddr_in>(),
                ))?);
            }
            header = libc::CMSG_NXTHDR(&message, header);
        }
    }
    let destination = destination.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "missing original UDP destination",
        )
    })?;
    let packet = PacketBuffer::copy_from_slice(&packet[..length as usize]);
    Ok(OriginalDatagram {
        client: decode_address(address)?,
        destination,
        packet,
    })
}

type ReplySocketCache = HashMap<SocketAddr, (Arc<Budgeted<UdpSocket>>, Instant)>;

/// Response sockets preserve the original destination as their source. The
/// cache is shared across sessions so simultaneous clients for one endpoint
/// reuse a single transparent socket; idle entries expire independently.
pub struct ReplySockets {
    inner: Mutex<ReplySocketCache>,
    idle: Duration,
}
impl ReplySockets {
    pub fn new(idle: Duration) -> Self {
        Self {
            inner: Mutex::new(HashMap::new()),
            idle,
        }
    }
    pub fn prune(&self) {
        self.inner
            .lock()
            .unwrap()
            .retain(|_, (_, used)| used.elapsed() < self.idle)
    }
    pub async fn send(&self, source: SocketAddr, client: SocketAddr, packet: &[u8]) -> Result<()> {
        let response = {
            let mut cache = self.inner.lock().unwrap();
            if !cache.contains_key(&source) {
                cache.retain(|_, (_, used)| used.elapsed() < self.idle);
                if cache.len() >= 16_384 {
                    bail!("transparent UDP reply socket cache is full")
                }
                let permit = resources::global().try_acquire(FdClass::Proxy, 1)?;
                let response = UdpSocket::from_std(socket(source, Protocol::UDP, None)?.into())?;
                cache.insert(
                    source,
                    (Arc::new(Budgeted::new(response, permit)), Instant::now()),
                );
            }
            let (response, used) = cache.get_mut(&source).unwrap();
            *used = Instant::now();
            response.clone()
        };
        response.send_to(packet, client).await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn ancillary_original_destination_without_privileges() {
        // RECVORIGDSTADDR can be exercised with local UDP even in containers
        // lacking CAP_NET_ADMIN; foreign-address reply binding needs privileges.
        let raw = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP)).unwrap();
        raw.set_nonblocking(true).unwrap();
        set_int(&raw, libc::IP_RECVORIGDSTADDR, 1).unwrap();
        raw.bind(&SockAddr::from(
            "127.0.0.1:0".parse::<SocketAddr>().unwrap(),
        ))
        .unwrap();
        let destination = raw.local_addr().unwrap().as_socket().unwrap();
        let io = TransparentUdp {
            scratch: Mutex::new(Box::new([0; 65_535])),
            // SAFETY: AsyncFd owns this socket; no code closes or replaces its descriptor.
            io: Budgeted::new(
                unsafe { AsyncFd::register(raw.into()).unwrap() },
                resources::global().try_acquire(FdClass::Proxy, 1).unwrap(),
            ),
        };
        let sender = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        sender.send_to(b"payload", destination).await.unwrap();
        let received = io.recv().await.unwrap();
        assert_eq!(received.destination, destination);
        assert_eq!(received.client, sender.local_addr().unwrap());
        assert_eq!(received.packet.as_ref(), b"payload");
        for length in [0, 64, 1200, 65_507] {
            let payload: Vec<_> = (0..length).map(|i| i as u8).collect();
            sender.send_to(&payload, destination).await.unwrap();
            let received = io.recv().await.unwrap();
            assert_eq!(received.packet.as_ref(), payload);
            assert_eq!(received.destination, destination);
        }
        sender.send_to(&[1; 128], destination).await.unwrap();
        drop(io.io.readable().await.unwrap());
        let error = recv_original(io.io.get_ref().get_ref(), &mut [0; 4])
            .err()
            .unwrap();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        // A would-block attempt neither manufactures a packet nor consumes pool memory.
        let error = recv_original(io.io.get_ref().get_ref(), &mut [0; 4])
            .err()
            .unwrap();
        assert_eq!(error.kind(), io::ErrorKind::WouldBlock);
    }
}
