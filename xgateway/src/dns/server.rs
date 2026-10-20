use super::DnsState;
use crate::resources::{self, Budgeted, FdClass};
use anyhow::{Context, Result, anyhow, bail};
use hickory_proto::op::Message;
use socket2::{Domain, Protocol, Socket, Type};
use std::{
    collections::HashMap,
    net::{Ipv4Addr, SocketAddr, SocketAddrV4},
    os::fd::AsRawFd,
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, Interest},
    net::{TcpListener, TcpStream, UdpSocket},
    sync::{Semaphore, watch},
    task::JoinSet,
    time::{interval, timeout},
};

pub struct DnsServer {
    udp: Arc<Budgeted<UdpSocket>>,
    tcp: Budgeted<TcpListener>,
    transparent: bool,
}

impl DnsServer {
    pub async fn bind(address: SocketAddr) -> Result<Self> {
        Self::bind_inner(address, false).await
    }
    /// Requires CAP_NET_ADMIN and accepts DNS packets assigned by tc/sk_assign.
    pub async fn bind_transparent(address: SocketAddr) -> Result<Self> {
        Self::bind_inner(address, true).await
    }
    async fn bind_inner(address: SocketAddr, transparent: bool) -> Result<Self> {
        if !address.is_ipv4() {
            bail!("DNS downstream listener is IPv4-only");
        }
        let udp = bind_udp(address, transparent)?;
        let actual = udp.local_addr()?;
        let permit = resources::global().try_acquire(FdClass::Dns, 1)?;
        let socket = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP))?;
        socket.set_reuse_address(true)?;
        if transparent {
            socket.set_ip_transparent_v4(true)?;
        }
        socket.set_nonblocking(true)?;
        socket.bind(&actual.into())?;
        socket.listen(1024)?;
        let tcp = Budgeted::new(TcpListener::from_std(socket.into())?, permit);
        Ok(Self {
            udp: Arc::new(udp),
            tcp,
            transparent,
        })
    }
    pub fn local_addr(&self) -> Result<SocketAddr> {
        Ok(self.udp.local_addr()?)
    }

    pub async fn run(self, state: Arc<DnsState>, shutdown: watch::Receiver<bool>) -> Result<()> {
        self.run_with_permits(state, shutdown, Arc::new(Semaphore::new(1024)))
            .await
    }

    pub(super) async fn run_with_permits(
        self,
        state: Arc<DnsState>,
        mut shutdown: watch::Receiver<bool>,
        permits: Arc<Semaphore>,
    ) -> Result<()> {
        let mut tasks = JoinSet::<()>::new();
        // Idle TCP framing is bounded separately; only active queries consume
        // the same forwarding capacity as UDP.
        let tcp_sessions = Arc::new(Semaphore::new(1024));
        let udp_requests = Arc::new(Semaphore::new(1024));
        let mut bytes = vec![0; 65_535];
        let mut replies = HashMap::<SocketAddr, (Arc<Budgeted<UdpSocket>>, Instant)>::new();
        let mut cleanup = interval(Duration::from_secs(30));
        loop {
            if *shutdown.borrow() {
                break;
            }
            tokio::select! {
                changed=shutdown.changed()=>{if changed.is_err() || *shutdown.borrow(){break;}},
                _=cleanup.tick()=>{
                    state.clean_expired()?;
                    replies.retain(|_,(_,used)|used.elapsed()<Duration::from_secs(120));
                },
                Some(result)=tasks.join_next(),if !tasks.is_empty()=>{if let Err(error)=result{tracing::warn!(%error,"DNS request task failed");}},
                received=recv_datagram(&self.udp,&mut bytes,self.transparent)=>{
                    let (length,client,destination)=received?;
                    let Ok(request_slot)=udp_requests.clone().try_acquire_owned() else{continue};
                    let Ok(permit)=permits.clone().try_acquire_owned() else{continue};
                    let sender=if self.transparent && destination!=self.udp.local_addr()? {
                        if let Some((socket,used))=replies.get_mut(&destination){*used=Instant::now();socket.clone()}
                        else {
                            replies.retain(|_,(_,used)|used.elapsed()<Duration::from_secs(120));
                            if replies.len()>=4096
                                && let Some(oldest)=replies.iter().min_by_key(|(_,(_,used))|*used).map(|(address,_)|*address)
                            {replies.remove(&oldest);}
                            let socket=match bind_udp(destination,true){
                                Ok(socket)=>Arc::new(socket),
                                Err(error)=>{
                                    if !resources::is_local_resource_error(&error) {
                                        tracing::warn!(%error,%destination,"cannot bind DNS reply source");
                                    }
                                    continue;
                                }
                            };
                            replies.insert(destination,(socket.clone(),Instant::now()));socket
                        }
                    }else{self.udp.clone()};
                    let packet=bytes[..length].to_vec();
                    let state=state.clone();
                    tasks.spawn(async move{
                        let _request_slot=request_slot;
                        let result = state.query(&packet,false).await;
                        drop(permit);
                        match result.and_then(|answer|limit_udp_answer(&packet,answer)) {
                            Ok(answer)=>{
                                let result=timeout(Duration::from_secs(3),sender.send_to(&answer,client))
                                    .await.context("DNS UDP reply timed out").and_then(|result|result.map_err(Into::into));
                                if let Err(error)=result{tracing::debug!(%error,"DNS UDP reply failed");}
                            },
                            Err(error)=>tracing::debug!(%error,"discard invalid DNS UDP query"),
                        }
                    });
                },
                accepted=resources::accept_tcp(&self.tcp,FdClass::Dns,1)=>{
                    let (stream,_,_reservation) = accepted?;
                    let Ok(session)=tcp_sessions.clone().try_acquire_owned()else{continue};
                    let state=state.clone();
                    let permits=permits.clone();
                    tasks.spawn(async move{
                        let _session=session;
                        if let Err(error)=serve_tcp(stream,state,permits).await{tracing::debug!(%error,"DNS TCP session ended");}
                    });
                }
            }
        }
        tasks.abort_all();
        while tasks.join_next().await.is_some() {}
        Ok(())
    }
}

fn bind_udp(address: SocketAddr, transparent: bool) -> Result<Budgeted<UdpSocket>> {
    let permit = resources::global().try_acquire(FdClass::Dns, 1)?;
    let socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    socket.set_reuse_address(true)?;
    socket.set_nonblocking(true)?;
    if transparent {
        socket.set_ip_transparent_v4(true)?;
        let enabled: libc::c_int = 1;
        // IP_RECVORIGDSTADDR asks recvmsg for the pre-interception destination.
        let result = unsafe {
            libc::setsockopt(
                socket.as_raw_fd(),
                libc::SOL_IP,
                libc::IP_RECVORIGDSTADDR,
                (&enabled as *const libc::c_int).cast(),
                std::mem::size_of_val(&enabled) as libc::socklen_t,
            )
        };
        if result != 0 {
            return Err(std::io::Error::last_os_error().into());
        }
    }
    socket
        .bind(&address.into())
        .with_context(|| format!("bind DNS UDP {address}"))?;
    Ok(Budgeted::new(UdpSocket::from_std(socket.into())?, permit))
}

async fn recv_datagram(
    socket: &UdpSocket,
    buffer: &mut [u8],
    transparent: bool,
) -> Result<(usize, SocketAddr, SocketAddr)> {
    if !transparent {
        let (length, client) = socket.recv_from(buffer).await?;
        return Ok((length, client, socket.local_addr()?));
    }
    loop {
        socket.readable().await?;
        match socket.try_io(Interest::READABLE, || {
            recv_original(socket.as_raw_fd(), buffer)
        }) {
            Ok(received) => return Ok(received),
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => continue,
            Err(error) => return Err(error.into()),
        }
    }
}

fn recv_original(
    fd: libc::c_int,
    buffer: &mut [u8],
) -> std::io::Result<(usize, SocketAddr, SocketAddr)> {
    // usize storage ensures ancillary headers are correctly aligned.
    let mut control = [0usize; 16];
    let mut peer: libc::sockaddr_in = unsafe { std::mem::zeroed() };
    let mut iovec = libc::iovec {
        iov_base: buffer.as_mut_ptr().cast(),
        iov_len: buffer.len(),
    };
    let mut header: libc::msghdr = unsafe { std::mem::zeroed() };
    header.msg_name = (&mut peer as *mut libc::sockaddr_in).cast();
    header.msg_namelen = std::mem::size_of_val(&peer) as libc::socklen_t;
    header.msg_iov = &mut iovec;
    header.msg_iovlen = 1;
    header.msg_control = control.as_mut_ptr().cast();
    header.msg_controllen = std::mem::size_of_val(&control);
    let received = unsafe { libc::recvmsg(fd, &mut header, 0) };
    if received < 0 {
        return Err(std::io::Error::last_os_error());
    }
    if header.msg_flags & (libc::MSG_TRUNC | libc::MSG_CTRUNC) != 0 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "truncated DNS datagram or ancillary data",
        ));
    }
    let mut destination = None;
    unsafe {
        let mut cmsg = libc::CMSG_FIRSTHDR(&header);
        while !cmsg.is_null() {
            if (*cmsg).cmsg_level == libc::SOL_IP
                && (*cmsg).cmsg_type == libc::IP_ORIGDSTADDR
                && (*cmsg).cmsg_len
                    >= libc::CMSG_LEN(std::mem::size_of::<libc::sockaddr_in>() as u32) as usize
            {
                let address =
                    std::ptr::read_unaligned(libc::CMSG_DATA(cmsg).cast::<libc::sockaddr_in>());
                destination = Some(sockaddr(address));
                break;
            }
            cmsg = libc::CMSG_NXTHDR(&header, cmsg);
        }
    }
    let destination = destination.ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "DNS original destination missing",
        )
    })?;
    Ok((received as usize, sockaddr(peer), destination))
}
fn sockaddr(address: libc::sockaddr_in) -> SocketAddr {
    SocketAddr::V4(SocketAddrV4::new(
        Ipv4Addr::from(address.sin_addr.s_addr.to_ne_bytes()),
        u16::from_be(address.sin_port),
    ))
}

async fn serve_tcp(
    mut stream: Budgeted<TcpStream>,
    state: Arc<DnsState>,
    permits: Arc<Semaphore>,
) -> Result<()> {
    loop {
        let length = match timeout(Duration::from_secs(30), stream.read_u16()).await? {
            Ok(length) => length,
            Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(()),
            Err(error) => return Err(error.into()),
        };
        if length < 12 {
            bail!("DNS TCP request too short");
        }
        let mut request = vec![0; usize::from(length)];
        timeout(Duration::from_secs(30), stream.read_exact(&mut request)).await??;
        let permit = permits
            .clone()
            .try_acquire_owned()
            .context("DNS forwarding capacity exhausted")?;
        let answer = state.query(&request, true).await;
        drop(permit);
        let answer = answer?;
        let length = u16::try_from(answer.len()).context("DNS reply too large")?;
        timeout(Duration::from_secs(30), async {
            stream.write_all(&length.to_be_bytes()).await?;
            stream.write_all(&answer).await
        })
        .await??;
    }
}

fn limit_udp_answer(request: &[u8], answer: Vec<u8>) -> Result<Vec<u8>> {
    let request = Message::from_vec(request)?;
    let limit = request
        .edns
        .as_ref()
        .map_or(512, |edns| usize::from(edns.max_payload()).clamp(512, 1232));
    if answer.len() <= limit {
        return Ok(answer);
    }
    let mut message = Message::from_vec(&answer)?;
    message.metadata.truncation = true;
    loop {
        let encoded = message.to_vec()?;
        if encoded.len() <= limit {
            return Ok(encoded);
        }
        if message.additionals.pop().is_some() {
            continue;
        }
        if message.authorities.pop().is_some() {
            continue;
        }
        if message.answers.pop().is_some() {
            continue;
        }
        return Err(anyhow!("DNS question cannot fit UDP response"));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::{
        op::{MessageType, Query},
        rr::{Name, RData, Record, RecordType, rdata::A},
    };

    #[tokio::test]
    async fn recvmsg_recovers_original_destination_and_client_address() {
        let receiver = bind_udp("127.0.0.1:0".parse().unwrap(), false).unwrap();
        let destination = receiver.local_addr().unwrap();
        let enabled: libc::c_int = 1;
        let result = unsafe {
            libc::setsockopt(
                receiver.as_raw_fd(),
                libc::SOL_IP,
                libc::IP_RECVORIGDSTADDR,
                (&enabled as *const libc::c_int).cast(),
                std::mem::size_of_val(&enabled) as libc::socklen_t,
            )
        };
        assert_eq!(result, 0);
        let sender = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let client = sender.local_addr().unwrap();
        sender.send_to(b"dns", destination).await.unwrap();
        let mut buffer = [0; 64];
        let (length, actual_client, actual_destination) =
            recv_datagram(&receiver, &mut buffer, true).await.unwrap();
        assert_eq!(&buffer[..length], b"dns");
        assert_eq!(actual_client, client);
        assert_eq!(actual_destination, destination);
    }

    #[test]
    fn udp_response_obeys_payload_limit_and_sets_truncated() {
        let mut request = Message::query();
        request.add_query(Query::query(
            Name::from_ascii("test.example.").unwrap(),
            RecordType::A,
        ));
        let mut response = request.clone();
        response.metadata.message_type = MessageType::Response;
        for number in 0..100 {
            response.add_answer(Record::from_rdata(
                Name::from_ascii("test.example.").unwrap(),
                60,
                RData::A(A(Ipv4Addr::new(203, 0, 113, number))),
            ));
        }
        let result =
            limit_udp_answer(&request.to_vec().unwrap(), response.to_vec().unwrap()).unwrap();
        assert!(result.len() <= 512);
        let decoded = Message::from_vec(&result).unwrap();
        assert!(decoded.metadata.truncation);
        assert_eq!(decoded.queries, request.queries);
    }
}
