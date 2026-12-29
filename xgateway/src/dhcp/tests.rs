use super::*;
use crate::config::StaticLease;
use dhcproto::v4::Flags;
use std::time::Duration;

fn configuration() -> (DhcpConfig, LanConfig) {
    (
        DhcpConfig {
            range: ["10.0.0.100".parse().unwrap(), "10.0.0.101".parse().unwrap()],
            lease: Duration::from_secs(3600),
            static_leases: vec![],
        },
        LanConfig {
            interface: "test0".into(),
            address: "10.0.0.1/24".parse().unwrap(),
            internal_routes: Vec::new(),
            return_gateway: None,
            return_networks: Vec::new(),
        },
    )
}

fn request(client: u8, kind: MessageType) -> Message {
    let mut message = Message::new_with_id(
        123 + u32::from(client),
        Ipv4Addr::UNSPECIFIED,
        Ipv4Addr::UNSPECIFIED,
        Ipv4Addr::UNSPECIFIED,
        Ipv4Addr::UNSPECIFIED,
        &[2, 0, 0, 0, 0, client],
    );
    message.opts_mut().insert(DhcpOption::MessageType(kind));
    message
}

fn selecting(client: u8, ip: Ipv4Addr) -> Message {
    let mut message = request(client, MessageType::Request);
    message
        .opts_mut()
        .insert(DhcpOption::RequestedIpAddress(ip));
    message
        .opts_mut()
        .insert(DhcpOption::ServerIdentifier("10.0.0.1".parse().unwrap()));
    message
}

fn message_type(message: &Message) -> MessageType {
    match message.opts().get(OptionCode::MessageType) {
        Some(DhcpOption::MessageType(kind)) => *kind,
        _ => panic!("no message type"),
    }
}

async fn acknowledge(manager: &mut LeaseManager, client: u8, now: i64) -> Ipv4Addr {
    let offer = manager
        .handle(&request(client, MessageType::Discover), now)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(message_type(&offer), MessageType::Offer);
    let mut selection = selecting(client, offer.yiaddr());
    selection
        .opts_mut()
        .insert(DhcpOption::ServerIdentifier(manager.server));
    let ack = manager.handle(&selection, now + 1).await.unwrap().unwrap();
    assert_eq!(message_type(&ack), MessageType::Ack);
    ack.yiaddr()
}

#[tokio::test]
async fn handshake_encodes_config_and_persists_before_ack() {
    let (config, lan) = configuration();
    let store = Store::open(":memory:").await.unwrap();
    let clock = FakeClock::new(100);
    let mut manager = controlled(&config, &lan, store.clone(), &clock).await;
    let discovery =
        decode_packet(&encode_packet(&request(1, MessageType::Discover)).unwrap()).unwrap();
    let offer = manager.handle(&discovery, 100).await.unwrap().unwrap();
    assert!(store.load_leases(100).await.unwrap().is_empty());
    let mut selecting = selecting(1, offer.yiaddr());
    selecting
        .opts_mut()
        .insert(DhcpOption::Hostname("laptop".into()));
    selecting
        .opts_mut()
        .insert(DhcpOption::ClientIdentifier(vec![1, 2, 0, 0, 0, 0, 1]));
    let ack = manager.handle(&selecting, 101).await.unwrap().unwrap();
    let ack = decode_packet(&encode_packet(&ack).unwrap()).unwrap();
    assert_eq!(ack.opcode(), Opcode::BootReply);
    assert_eq!(ack.xid(), selecting.xid());
    assert_eq!(ack.chaddr(), selecting.chaddr());
    assert_eq!(message_type(&ack), MessageType::Ack);
    assert!(
        matches!(ack.opts().get(OptionCode::Router), Some(DhcpOption::Router(ips)) if ips == &vec![lan.address.addr()])
    );
    assert!(
        matches!(ack.opts().get(OptionCode::DomainNameServer), Some(DhcpOption::DomainNameServer(ips)) if ips == &vec![lan.address.addr()])
    );
    assert!(matches!(
        ack.opts().get(OptionCode::AddressLeaseTime),
        Some(DhcpOption::AddressLeaseTime(3600))
    ));
    assert!(matches!(
        ack.opts().get(OptionCode::Renewal),
        Some(DhcpOption::Renewal(1800))
    ));
    assert!(matches!(
        ack.opts().get(OptionCode::Rebinding),
        Some(DhcpOption::Rebinding(3150))
    ));
    assert_eq!(
        store.load_leases(101).await.unwrap()[0].hostname.as_deref(),
        Some("laptop")
    );
    assert_eq!(manager.active_leases(101), 1);
    clock.update(3701, 3_701_000);
    assert_eq!(manager.active_leases(3701), 0);
}

#[tokio::test]
async fn offers_reserve_addresses_until_expiry_without_duplicates() {
    let (config, lan) = configuration();
    let mut manager =
        LeaseManager::new_at(&config, &lan, Store::open(":memory:").await.unwrap(), 100)
            .await
            .unwrap();
    let first = manager
        .handle(&request(1, MessageType::Discover), 100)
        .await
        .unwrap()
        .unwrap();
    let retry = manager
        .handle(&request(1, MessageType::Discover), 101)
        .await
        .unwrap()
        .unwrap();
    let second = manager
        .handle(&request(2, MessageType::Discover), 100)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(first.yiaddr(), retry.yiaddr());
    assert_ne!(first.yiaddr(), second.yiaddr());
    assert!(
        manager
            .handle(&request(3, MessageType::Discover), 110)
            .await
            .unwrap()
            .is_none()
    );
    let third = manager
        .handle(&request(3, MessageType::Discover), 162)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(third.yiaddr(), first.yiaddr());
    let bad_request = manager
        .handle(&selecting(1, first.yiaddr()), 163)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(message_type(&bad_request), MessageType::Nak);
    let third_ack = manager
        .handle(&selecting(3, third.yiaddr()), 164)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(message_type(&third_ack), MessageType::Ack);
}

#[tokio::test]
async fn reservations_are_exclusive_and_can_be_outside_dynamic_pool() {
    let (mut config, lan) = configuration();
    config.static_leases.push(StaticLease {
        egress: None,
        mac: "02:00:00:00:00:01".into(),
        ip: config.range[0],
    });
    config.static_leases.push(StaticLease {
        egress: None,
        mac: "02:00:00:00:00:03".into(),
        ip: "10.0.0.10".parse().unwrap(),
    });
    let mut manager =
        LeaseManager::new_at(&config, &lan, Store::open(":memory:").await.unwrap(), 100)
            .await
            .unwrap();
    assert_eq!(acknowledge(&mut manager, 2, 100).await, config.range[1]);
    assert_eq!(acknowledge(&mut manager, 1, 100).await, config.range[0]);
    assert_eq!(
        acknowledge(&mut manager, 3, 100).await,
        "10.0.0.10".parse::<Ipv4Addr>().unwrap()
    );
    let reply = manager
        .handle(&selecting(4, config.range[0]), 110)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(message_type(&reply), MessageType::Nak);
}

#[tokio::test]
async fn restart_restores_reboot_and_renewal_but_not_expired_leases() {
    let (config, lan) = configuration();
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("dhcp.db");
    let store = Store::open(&path).await.unwrap();
    let clock = FakeClock::new(100);
    let mut manager = controlled(&config, &lan, store, &clock).await;
    let ip = acknowledge(&mut manager, 1, 100).await;
    drop(manager);
    let reopened = Store::open(&path).await.unwrap();
    clock.update(200, 200_000);
    let mut manager = controlled(&config, &lan, reopened.clone(), &clock).await;
    let mut reboot = request(1, MessageType::Request);
    reboot.opts_mut().insert(DhcpOption::RequestedIpAddress(ip));
    assert_eq!(
        message_type(&manager.handle(&reboot, 200).await.unwrap().unwrap()),
        MessageType::Ack
    );
    let mut renew = request(1, MessageType::Request);
    renew.set_ciaddr(ip);
    clock.update(300, 300_000);
    let response = manager.handle(&renew, 300).await.unwrap().unwrap();
    assert_eq!(message_type(&response), MessageType::Ack);
    assert_eq!(
        response_destination(&renew, &response),
        SocketAddrV4::new(ip, 68).into()
    );
    assert_eq!(reopened.load_leases(300).await.unwrap()[0].expires_at, 3900);
    drop(manager);
    clock.update(4000, 4_000_000);
    let mut manager = controlled(&config, &lan, reopened, &clock).await;
    assert_eq!(manager.active_leases(4000), 0);
    assert_eq!(acknowledge(&mut manager, 2, 4000).await, ip);
    let wrong_renewal = manager.handle(&renew, 4005).await.unwrap().unwrap();
    assert_eq!(message_type(&wrong_renewal), MessageType::Nak);
    assert_eq!(
        response_destination(&renew, &wrong_renewal),
        SocketAddrV4::new(Ipv4Addr::BROADCAST, 68).into()
    );
}

#[tokio::test]
async fn changed_reservations_preserve_incompatible_restored_ack_promises() {
    let (mut config, lan) = configuration();
    let store = Store::open(":memory:").await.unwrap();
    let clock = FakeClock::new(100);
    let mut manager = controlled(&config, &lan, store.clone(), &clock).await;
    let ip = acknowledge(&mut manager, 1, 100).await;
    drop(manager);
    config.static_leases.push(StaticLease {
        egress: None,
        mac: "02:00:00:00:00:02".into(),
        ip,
    });
    clock.update(200, 200_000);
    let mut manager = controlled(&config, &lan, store.clone(), &clock).await;
    assert_eq!(store.load_leases(200).await.unwrap()[0].ip, ip);
    assert!(
        manager
            .handle(&request(2, MessageType::Discover), 200)
            .await
            .unwrap()
            .is_none()
    );
    clock.update(3701, 3_701_000);
    assert_eq!(acknowledge(&mut manager, 2, 3701).await, ip);
}

#[tokio::test]
async fn other_server_selection_is_silent_and_frees_pending_offer() {
    let (mut config, lan) = configuration();
    config.range[1] = config.range[0];
    let mut manager =
        LeaseManager::new_at(&config, &lan, Store::open(":memory:").await.unwrap(), 100)
            .await
            .unwrap();
    let offer = manager
        .handle(&request(1, MessageType::Discover), 100)
        .await
        .unwrap()
        .unwrap();
    let mut selected_other = selecting(1, offer.yiaddr());
    selected_other
        .opts_mut()
        .insert(DhcpOption::ServerIdentifier("10.0.0.2".parse().unwrap()));
    assert!(
        manager
            .handle(&selected_other, 101)
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(acknowledge(&mut manager, 2, 102).await, offer.yiaddr());
}

#[tokio::test]
async fn release_and_decline_only_affect_the_owning_client() {
    let (config, lan) = configuration();
    let store = Store::open(":memory:").await.unwrap();
    let mut manager = LeaseManager::new_at(&config, &lan, store.clone(), 100)
        .await
        .unwrap();
    let ip = acknowledge(&mut manager, 1, 100).await;
    let mut release = request(2, MessageType::Release);
    release.set_ciaddr(ip);
    release
        .opts_mut()
        .insert(DhcpOption::ServerIdentifier(lan.address.addr()));
    manager.handle(&release, 110).await.unwrap();
    assert_eq!(manager.active_leases(110), 1);
    release.set_chaddr(&[2, 0, 0, 0, 0, 1]);
    manager.handle(&release, 111).await.unwrap();
    assert!(store.load_leases(111).await.unwrap().is_empty());
    let offer = manager
        .handle(&request(2, MessageType::Discover), 112)
        .await
        .unwrap()
        .unwrap();
    let mut decline = request(2, MessageType::Decline);
    decline
        .opts_mut()
        .insert(DhcpOption::ServerIdentifier(lan.address.addr()));
    decline
        .opts_mut()
        .insert(DhcpOption::RequestedIpAddress(offer.yiaddr()));
    manager.handle(&decline, 113).await.unwrap();
    let other = manager
        .handle(&request(3, MessageType::Discover), 114)
        .await
        .unwrap()
        .unwrap();
    assert_ne!(other.yiaddr(), offer.yiaddr());
    let reclaimed = manager
        .handle(&request(4, MessageType::Discover), 714)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(reclaimed.yiaddr(), offer.yiaddr());
}

#[tokio::test]
async fn inform_returns_configuration_without_creating_a_lease() {
    let (config, lan) = configuration();
    let store = Store::open(":memory:").await.unwrap();
    let mut manager = LeaseManager::new_at(&config, &lan, store.clone(), 100)
        .await
        .unwrap();
    let mut inform = request(1, MessageType::Inform);
    inform.set_ciaddr("10.0.0.10".parse::<Ipv4Addr>().unwrap());
    let response = manager.handle(&inform, 100).await.unwrap().unwrap();
    assert_eq!(message_type(&response), MessageType::Ack);
    assert!(response.yiaddr().is_unspecified());
    assert!(response.opts().get(OptionCode::AddressLeaseTime).is_none());
    assert!(store.load_leases(100).await.unwrap().is_empty());
}

#[tokio::test]
async fn invalid_request_state_and_wrong_transaction_never_ack() {
    let (config, lan) = configuration();
    let mut manager =
        LeaseManager::new_at(&config, &lan, Store::open(":memory:").await.unwrap(), 100)
            .await
            .unwrap();
    let offer = manager
        .handle(&request(1, MessageType::Discover), 100)
        .await
        .unwrap()
        .unwrap();
    let mut wrong_xid = selecting(1, offer.yiaddr());
    wrong_xid.set_xid(9999);
    assert_eq!(
        message_type(&manager.handle(&wrong_xid, 101).await.unwrap().unwrap()),
        MessageType::Nak
    );
    let mut malformed = selecting(1, offer.yiaddr());
    malformed.set_ciaddr(offer.yiaddr());
    assert!(manager.handle(&malformed, 101).await.unwrap().is_none());
    let unknown_reboot = {
        let mut m = request(2, MessageType::Request);
        m.opts_mut()
            .insert(DhcpOption::RequestedIpAddress(config.range[1]));
        m
    };
    assert!(
        manager
            .handle(&unknown_reboot, 101)
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn sqlite_conflict_produces_no_ack_or_in_memory_assignment() {
    let (config, lan) = configuration();
    let store = Store::open(":memory:").await.unwrap();
    let mut manager = LeaseManager::new_at(&config, &lan, store.clone(), 100)
        .await
        .unwrap();
    let offer = manager
        .handle(&request(1, MessageType::Discover), 100)
        .await
        .unwrap()
        .unwrap();
    // Simulate a durable write that the manager has not observed, forcing the ACK commit to fail.
    store
        .upsert_lease(&Lease {
            lan_id: DEFAULT_LAN_ID.into(),
            mac: "02:00:00:00:00:02".into(),
            ip: offer.yiaddr(),
            hostname: None,
            updated_at: 100,
            expires_at: 1000,
        })
        .await
        .unwrap();
    assert!(
        manager
            .handle(&selecting(1, offer.yiaddr()), 101)
            .await
            .is_err()
    );
    assert_eq!(manager.active_leases(101), 0);
    assert_eq!(
        store.load_leases(101).await.unwrap()[0].mac,
        "02:00:00:00:00:02"
    );
}

#[test]
fn malformed_packets_and_destination_modes() {
    let message = request(1, MessageType::Discover);
    let mut encoded = encode_packet(&message).unwrap();
    assert!(decode_packet(&encoded[..239]).is_err());
    encoded[2] = 255;
    assert!(decode_packet(&encoded).is_err());
    encoded[2] = 6;
    encoded[236] = 0;
    assert!(decode_packet(&encoded).is_err());
    let mut response = message.clone();
    response
        .opts_mut()
        .insert(DhcpOption::MessageType(MessageType::Offer));
    assert_eq!(
        response_destination(&message, &response),
        SocketAddrV4::new(Ipv4Addr::BROADCAST, 68).into()
    );
    let mut relay = message.clone();
    relay.set_giaddr("10.0.0.2".parse::<Ipv4Addr>().unwrap());
    assert_eq!(
        response_destination(&relay, &response),
        SocketAddrV4::new("10.0.0.2".parse().unwrap(), 67).into()
    );
    let mut renew = message.clone();
    renew
        .set_ciaddr("10.0.0.100".parse::<Ipv4Addr>().unwrap())
        .set_flags(Flags::default().set_broadcast());
    assert_eq!(
        response_destination(&renew, &response),
        SocketAddrV4::new(Ipv4Addr::BROADCAST, 68).into()
    );
}

#[tokio::test]
async fn unprivileged_udp_handshake_and_shutdown() {
    let (config, lan) = configuration();
    let store = Store::open(":memory:").await.unwrap();
    let manager = LeaseManager::new_at(&config, &lan, store.clone(), unix_now().unwrap())
        .await
        .unwrap();
    let mut service = DhcpService {
        interface: lan.interface.clone(),
        manager,
        management: None,
    };
    let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let server_address = server.local_addr().unwrap();
    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let client_port = client.local_addr().unwrap().port();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let task = tokio::spawn(async move {
        service
            .serve_inner(server, shutdown_rx, Some(client_port), None, None)
            .await
    });
    let mut buffer = [0; 4096];
    client.send_to(&[0, 1, 2], server_address).await.unwrap();
    client
        .send_to(
            &encode_packet(&request(1, MessageType::Discover)).unwrap(),
            server_address,
        )
        .await
        .unwrap();
    let (n, _) = tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut buffer))
        .await
        .unwrap()
        .unwrap();
    let offer = decode_packet(&buffer[..n]).unwrap();
    assert_eq!(message_type(&offer), MessageType::Offer);
    client
        .send_to(
            &encode_packet(&selecting(1, offer.yiaddr())).unwrap(),
            server_address,
        )
        .await
        .unwrap();
    let (n, _) = tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut buffer))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        message_type(&decode_packet(&buffer[..n]).unwrap()),
        MessageType::Ack
    );
    assert_eq!(
        store.load_leases(unix_now().unwrap()).await.unwrap().len(),
        1
    );
    shutdown_tx.send(true).unwrap();
    tokio::time::timeout(Duration::from_secs(2), task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn live_pool_and_static_refresh_preserves_ownership_until_release() {
    let (mut config, lan) = configuration();
    let store = Store::open(":memory:").await.unwrap();
    let mut manager = LeaseManager::new_at(&config, &lan, store.clone(), 100)
        .await
        .unwrap();
    let old_ip = acknowledge(&mut manager, 1, 100).await;
    config.range = ["10.0.0.101".parse().unwrap(), "10.0.0.102".parse().unwrap()];
    config.lease = Duration::from_secs(900);
    config.static_leases.push(StaticLease {
        egress: None,
        mac: "02:00:00:00:00:03".into(),
        ip: old_ip,
    });
    let mut manager = manager.refresh(&config, &lan, 110).await.unwrap();
    // The client already owns .100 for its full lease. A new reservation cannot steal it.
    assert_eq!(manager.active_leases(110), 1);
    assert_eq!(store.load_leases(110).await.unwrap()[0].ip, old_ip);
    assert!(
        manager
            .handle(&request(3, MessageType::Discover), 111)
            .await
            .unwrap()
            .is_none()
    );
    let other_ip = acknowledge(&mut manager, 2, 112).await;
    assert_eq!(other_ip, config.range[0]);
    let other_lease = store
        .load_leases(114)
        .await
        .unwrap()
        .into_iter()
        .find(|lease| lease.ip == other_ip)
        .unwrap();
    assert_eq!(other_lease.expires_at, 1013);
    let mut release = request(1, MessageType::Release);
    release.set_ciaddr(old_ip);
    release
        .opts_mut()
        .insert(DhcpOption::ServerIdentifier(lan.address.addr()));
    manager.handle(&release, 120).await.unwrap();
    assert_eq!(acknowledge(&mut manager, 3, 121).await, old_ip);
}

#[tokio::test]
async fn compatible_lease_offer_and_decline_survive_live_refresh() {
    let (mut config, lan) = configuration();
    config.range[1] = "10.0.0.102".parse().unwrap();
    let store = Store::open(":memory:").await.unwrap();
    let mut manager = LeaseManager::new_at(&config, &lan, store.clone(), 100)
        .await
        .unwrap();
    let active_ip = acknowledge(&mut manager, 1, 100).await;
    let declined = manager
        .handle(&request(2, MessageType::Discover), 102)
        .await
        .unwrap()
        .unwrap()
        .yiaddr();
    let mut decline = request(2, MessageType::Decline);
    decline
        .opts_mut()
        .insert(DhcpOption::RequestedIpAddress(declined));
    decline
        .opts_mut()
        .insert(DhcpOption::ServerIdentifier(lan.address.addr()));
    manager.handle(&decline, 103).await.unwrap();
    let offered = manager
        .handle(&request(3, MessageType::Discover), 104)
        .await
        .unwrap()
        .unwrap()
        .yiaddr();
    config.lease = Duration::from_secs(900);
    let mut manager = manager.refresh(&config, &lan, 105).await.unwrap();
    assert!(
        manager
            .handle(&request(4, MessageType::Discover), 106)
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(
        message_type(
            &manager
                .handle(&selecting(3, offered), 107)
                .await
                .unwrap()
                .unwrap()
        ),
        MessageType::Ack
    );
    let mut renew = request(1, MessageType::Request);
    renew.set_ciaddr(active_ip);
    assert_eq!(
        message_type(&manager.handle(&renew, 108).await.unwrap().unwrap()),
        MessageType::Ack
    );
    let renewed = store
        .load_leases(108)
        .await
        .unwrap()
        .into_iter()
        .find(|lease| lease.ip == active_ip)
        .unwrap();
    assert_eq!(renewed.expires_at, 1008);
}

#[tokio::test]
async fn invalid_live_refresh_keeps_previous_state_and_durable_lease() {
    let (mut config, lan) = configuration();
    let store = Store::open(":memory:").await.unwrap();
    let mut manager = LeaseManager::new_at(&config, &lan, store.clone(), 100)
        .await
        .unwrap();
    let ip = acknowledge(&mut manager, 1, 100).await;
    config.range[0] = lan.address.addr();
    assert!(manager.refresh(&config, &lan, 110).await.is_err());
    assert_eq!(store.load_leases(110).await.unwrap()[0].ip, ip);
    let mut renew = request(1, MessageType::Request);
    renew.set_ciaddr(ip);
    assert_eq!(
        message_type(&manager.handle(&renew, 111).await.unwrap().unwrap()),
        MessageType::Ack
    );
}

#[tokio::test]
async fn live_configuration_uses_the_same_udp_socket() {
    let (config, lan) = configuration();
    let store = Store::open(":memory:").await.unwrap();
    let mut manager = LeaseManager::new_at(&config, &lan, store.clone(), unix_now().unwrap())
        .await
        .unwrap();
    let previous_ip = acknowledge(&mut manager, 1, unix_now().unwrap()).await;
    let mut service = DhcpService {
        interface: lan.interface.clone(),
        manager,
        management: None,
    };
    let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let server_address = server.local_addr().unwrap();
    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let client_port = client.local_addr().unwrap().port();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let (update_tx, update_rx) = watch::channel((config.clone(), lan.clone()));
    let mut updated = config;
    updated.range = ["10.0.0.102".parse().unwrap(), "10.0.0.103".parse().unwrap()];
    updated.lease = Duration::from_secs(900);
    update_tx.send((updated, lan)).unwrap();
    let task = tokio::spawn(async move {
        service
            .serve_inner(
                server,
                shutdown_rx,
                Some(client_port),
                Some(update_rx),
                None,
            )
            .await
    });
    let mut buffer = [0; 4096];
    client
        .send_to(
            &encode_packet(&request(2, MessageType::Discover)).unwrap(),
            server_address,
        )
        .await
        .unwrap();
    let (length, source) =
        tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut buffer))
            .await
            .unwrap()
            .unwrap();
    assert_eq!(source, server_address);
    let offer = decode_packet(&buffer[..length]).unwrap();
    assert_eq!(offer.yiaddr(), "10.0.0.102".parse::<Ipv4Addr>().unwrap());
    assert!(matches!(
        offer.opts().get(OptionCode::AddressLeaseTime),
        Some(DhcpOption::AddressLeaseTime(900))
    ));
    client
        .send_to(
            &encode_packet(&selecting(2, offer.yiaddr())).unwrap(),
            server_address,
        )
        .await
        .unwrap();
    let (length, source) =
        tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut buffer))
            .await
            .unwrap()
            .unwrap();
    assert_eq!(source, server_address);
    assert_eq!(
        message_type(&decode_packet(&buffer[..length]).unwrap()),
        MessageType::Ack
    );
    assert!(
        store
            .load_leases(unix_now().unwrap())
            .await
            .unwrap()
            .iter()
            .any(|lease| lease.ip == previous_ip)
    );
    // Losing the updater closes that channel without spinning or closing the DHCP listener.
    drop(update_tx);
    client
        .send_to(
            &encode_packet(&request(3, MessageType::Discover)).unwrap(),
            server_address,
        )
        .await
        .unwrap();
    let (length, source) =
        tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut buffer))
            .await
            .unwrap()
            .unwrap();
    assert_eq!(source, server_address);
    assert_eq!(
        decode_packet(&buffer[..length]).unwrap().yiaddr(),
        "10.0.0.103".parse::<Ipv4Addr>().unwrap()
    );
    shutdown_tx.send(true).unwrap();
    tokio::time::timeout(Duration::from_secs(2), task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn acknowledged_updates_wait_for_activation_and_abandon_prepared_changes() {
    let (config, lan) = configuration();
    let store = Store::open(":memory:").await.unwrap();
    let mut manager = LeaseManager::new_at(&config, &lan, store.clone(), unix_now().unwrap())
        .await
        .unwrap();
    acknowledge(&mut manager, 1, unix_now().unwrap()).await;
    let mut service = DhcpService {
        interface: lan.interface.clone(),
        manager,
        management: None,
    };
    let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let server_address = server.local_addr().unwrap();
    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let client_port = client.local_addr().unwrap().port();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let (command_tx, command_rx) = mpsc::channel(4);
    let task = tokio::spawn(async move {
        service
            .serve_inner(
                server,
                shutdown_rx,
                Some(client_port),
                None,
                Some(command_rx),
            )
            .await
    });

    let mut invalid = config.clone();
    invalid.range[0] = lan.address.addr();
    let (result_tx, result_rx) = oneshot::channel();
    let (_activation, pending) = watch::channel(false);
    command_tx
        .send(DhcpUpdate {
            config: invalid,
            lan: lan.clone(),
            activation: pending,
            result: result_tx,
        })
        .await
        .unwrap();
    assert!(
        tokio::time::timeout(Duration::from_secs(2), result_rx)
            .await
            .unwrap()
            .unwrap()
            .is_err()
    );
    let mut buffer = [0; 4096];
    client
        .send_to(
            &encode_packet(&request(2, MessageType::Discover)).unwrap(),
            server_address,
        )
        .await
        .unwrap();
    let (length, source) =
        tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut buffer))
            .await
            .unwrap()
            .unwrap();
    assert_eq!(source, server_address);
    assert_eq!(
        decode_packet(&buffer[..length]).unwrap().yiaddr(),
        config.range[1]
    );

    let mut updated = config.clone();
    updated.range = ["10.0.0.102".parse().unwrap(), "10.0.0.103".parse().unwrap()];
    updated.lease = Duration::from_secs(900);
    let (result_tx, result_rx) = oneshot::channel();
    let (activation, pending) = watch::channel(false);
    command_tx
        .send(DhcpUpdate {
            config: updated,
            lan: lan.clone(),
            activation: pending,
            result: result_tx,
        })
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(2), result_rx)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    client
        .send_to(
            &encode_packet(&request(3, MessageType::Discover)).unwrap(),
            server_address,
        )
        .await
        .unwrap();
    assert!(
        tokio::time::timeout(Duration::from_millis(20), client.recv_from(&mut buffer))
            .await
            .is_err()
    );
    activation.send_replace(true);
    drop(activation);
    let (length, source) =
        tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut buffer))
            .await
            .unwrap()
            .unwrap();
    assert_eq!(source, server_address);
    let offer = decode_packet(&buffer[..length]).unwrap();
    assert_eq!(offer.yiaddr(), "10.0.0.102".parse::<Ipv4Addr>().unwrap());
    assert!(matches!(
        offer.opts().get(OptionCode::AddressLeaseTime),
        Some(DhcpOption::AddressLeaseTime(900))
    ));
    client
        .send_to(
            &encode_packet(&selecting(3, offer.yiaddr())).unwrap(),
            server_address,
        )
        .await
        .unwrap();
    let (length, source) =
        tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut buffer))
            .await
            .unwrap()
            .unwrap();
    assert_eq!(source, server_address);
    assert_eq!(
        message_type(&decode_packet(&buffer[..length]).unwrap()),
        MessageType::Ack
    );

    let mut canceled = config;
    canceled.range = ["10.0.0.104".parse().unwrap(), "10.0.0.105".parse().unwrap()];
    let (result_tx, result_rx) = oneshot::channel();
    let (activation, pending) = watch::channel(false);
    command_tx
        .send(DhcpUpdate {
            config: canceled,
            lan,
            activation: pending,
            result: result_tx,
        })
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(2), result_rx)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    drop(activation);
    drop(command_tx);
    client
        .send_to(
            &encode_packet(&request(4, MessageType::Discover)).unwrap(),
            server_address,
        )
        .await
        .unwrap();
    let (length, source) =
        tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut buffer))
            .await
            .unwrap()
            .unwrap();
    assert_eq!(source, server_address);
    assert_eq!(
        decode_packet(&buffer[..length]).unwrap().yiaddr(),
        "10.0.0.103".parse::<Ipv4Addr>().unwrap()
    );
    shutdown_tx.send(true).unwrap();
    tokio::time::timeout(Duration::from_secs(2), task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
}

#[derive(Clone)]
struct FakeClock(std::sync::Arc<std::sync::Mutex<ClockSample>>);
impl FakeClock {
    fn new(now: i64) -> Self {
        Self(std::sync::Arc::new(std::sync::Mutex::new(ClockSample {
            boot_id: "boot-test".into(),
            boottime_ms: now * 1000,
            unix_seconds: now,
            utc_trusted: true,
        })))
    }
    fn update(&self, wall: i64, mono: i64) {
        let mut value = self.0.lock().unwrap();
        value.unix_seconds = wall;
        value.boottime_ms = mono;
    }
    fn reboot(&self, trusted: bool) {
        let mut value = self.0.lock().unwrap();
        value.boot_id = "boot-reboot".into();
        value.boottime_ms = 0;
        value.utc_trusted = trusted;
    }
}
impl DhcpClock for FakeClock {
    fn sample(&self) -> Result<ClockSample> {
        Ok(self.0.lock().unwrap().clone())
    }
}
async fn controlled(
    config: &DhcpConfig,
    lan: &LanConfig,
    store: Store,
    clock: &FakeClock,
) -> LeaseManager {
    LeaseManager::new_with_clock(config, lan, store, std::sync::Arc::new(clock.clone()))
        .await
        .unwrap()
}
fn current_id(manager: &LeaseManager, client: u8) -> String {
    manager.identities[&format!("02:00:00:00:00:{client:02x}")]
        .lease_id
        .clone()
}

#[tokio::test]
async fn lease_identity_is_stable_on_renew_and_changes_after_release_or_expiry() {
    let (config, lan) = configuration();
    let store = Store::open(":memory:").await.unwrap();
    let clock = FakeClock::new(100);
    let mut manager = controlled(&config, &lan, store.clone(), &clock).await;
    let ip = acknowledge(&mut manager, 1, 100).await;
    let first = current_id(&manager, 1);
    let mut renew = request(1, MessageType::Request);
    renew.set_ciaddr(ip);
    clock.update(200, 200_000);
    assert_eq!(
        message_type(&manager.handle(&renew, 200).await.unwrap().unwrap()),
        MessageType::Ack
    );
    assert_eq!(current_id(&manager, 1), first);
    drop(manager);
    let mut manager = controlled(&config, &lan, store, &clock).await;
    assert_eq!(current_id(&manager, 1), first);
    let mut changed = renew.clone();
    changed
        .opts_mut()
        .insert(DhcpOption::ClientIdentifier(vec![1, 99]));
    assert_eq!(
        message_type(&manager.handle(&changed, 201).await.unwrap().unwrap()),
        MessageType::Nak
    );
    assert_eq!(current_id(&manager, 1), first);
    let mut release = request(1, MessageType::Release);
    release.set_ciaddr(ip);
    release
        .opts_mut()
        .insert(DhcpOption::ServerIdentifier(lan.address.addr()));
    manager.handle(&release, 202).await.unwrap();
    acknowledge(&mut manager, 1, 203).await;
    let second = current_id(&manager, 1);
    assert_ne!(first, second);
    clock.update(4000, 4_000_000);
    acknowledge(&mut manager, 1, 4000).await;
    assert_ne!(second, current_id(&manager, 1));
}

#[tokio::test]
async fn revoke_guard_blocks_every_identity_survives_refresh_and_restart() {
    let (config, lan) = configuration();
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("guards.db");
    let store = Store::open(&path).await.unwrap();
    let clock = FakeClock::new(100);
    let mut manager = controlled(&config, &lan, store.clone(), &clock).await;
    let ip = acknowledge(&mut manager, 1, 100).await;
    let id = current_id(&manager, 1);
    assert!(
        manager
            .revoke("02:00:00:00:00:01", "wrong")
            .await
            .unwrap_err()
            .to_string()
            .contains("lease_conflict")
    );
    let revoked = manager.revoke("02:00:00:00:00:01", &id).await.unwrap();
    assert!(!revoked.already_revoked);
    assert!(!manager.view(10).unwrap().degraded);
    assert_eq!(revoked.revoked.hold_until, 3761);
    assert!(store.load_leases(100).await.unwrap().is_empty());
    assert!(
        manager
            .revoke("02:00:00:00:00:01", &id)
            .await
            .unwrap()
            .already_revoked
    );
    let mut renew = request(1, MessageType::Request);
    renew.set_ciaddr(ip);
    assert_eq!(
        message_type(&manager.handle(&renew, 102).await.unwrap().unwrap()),
        MessageType::Nak
    );
    assert_ne!(acknowledge(&mut manager, 1, 103).await, ip);
    let next = current_id(&manager, 1);
    assert_ne!(id, next);
    assert!(
        manager
            .revoke("02:00:00:00:00:01", &id)
            .await
            .unwrap_err()
            .to_string()
            .contains("lease_conflict")
    );
    let mut changed = config.clone();
    changed.static_leases.push(StaticLease {
        egress: None,
        mac: "02:00:00:00:00:02".into(),
        ip,
    });
    let mut manager = manager.refresh(&changed, &lan, 105).await.unwrap();
    assert!(
        manager
            .handle(&request(2, MessageType::Discover), 106)
            .await
            .unwrap()
            .is_none()
    );
    drop(manager);
    drop(store);
    let store = Store::open(&path).await.unwrap();
    let mut manager = controlled(&changed, &lan, store, &clock).await;
    assert!(
        manager
            .handle(&request(2, MessageType::Discover), 107)
            .await
            .unwrap()
            .is_none()
    );
    let view = manager.view(100).unwrap();
    assert_eq!(view.pool.held_by_guards, 1);
    assert_eq!(view.pool.reserved_in_pool, 1);
    assert_eq!(view.pool.unavailable_unique_ips, 2);
    assert_eq!(view.items.iter().filter(|v| v.kind == "guard").count(), 1);
}

#[tokio::test]
async fn revoke_static_fails_and_effect_failure_rolls_back_every_persistent_change() {
    let (mut config, lan) = configuration();
    let store = Store::open(":memory:").await.unwrap();
    let clock = FakeClock::new(100);
    config.static_leases.push(StaticLease {
        egress: None,
        mac: "02:00:00:00:00:02".into(),
        ip: config.range[1],
    });
    let mut manager = controlled(&config, &lan, store.clone(), &clock).await;
    acknowledge(&mut manager, 2, 100).await;
    let static_id = current_id(&manager, 2);
    assert!(
        manager
            .revoke("02:00:00:00:00:02", &static_id)
            .await
            .unwrap_err()
            .to_string()
            .contains("lease_static")
    );
    acknowledge(&mut manager, 1, 100).await;
    let id = current_id(&manager, 1);
    let error = manager
        .revoke_with_effect(
            "02:00:00:00:00:01",
            &id,
            Some(Box::new(|_| anyhow::bail!("audit write failed"))),
        )
        .await
        .unwrap_err();
    assert!(error.to_string().contains("audit write"));
    assert_eq!(store.load_leases(100).await.unwrap().len(), 2);
    assert!(store.dhcp_guards(DEFAULT_LAN_ID).await.unwrap().is_empty());
    assert_eq!(manager.active_leases(100), 2);
    let result = manager
        .revoke_with_effect(
            "02:00:00:00:00:01",
            &id,
            Some(Box::new(|tx| {
                tx.execute_batch("CREATE TABLE audit_probe(id TEXT)")?;
                tx.execute("INSERT INTO audit_probe VALUES('revoked')", [])?;
                Ok(())
            })),
        )
        .await
        .unwrap();
    assert_eq!(result.revoked.lease_id, id);
    assert_eq!(store.dhcp_guards(DEFAULT_LAN_ID).await.unwrap().len(), 1);
}

#[tokio::test]
async fn guards_ignore_wall_clock_jumps_and_recover_unknown_cross_boot_conservatively() {
    let (config, lan) = configuration();
    let store = Store::open(":memory:").await.unwrap();
    let clock = FakeClock::new(100);
    let mut manager = controlled(&config, &lan, store.clone(), &clock).await;
    let ip = acknowledge(&mut manager, 1, 100).await;
    let id = current_id(&manager, 1);
    manager.revoke("02:00:00:00:00:01", &id).await.unwrap();
    clock.update(99_999_999, 101_000);
    manager.cleanup(99_999_999);
    assert!(!manager.available("02:00:00:00:00:02", ip));
    clock.update(0, 102_000);
    manager.cleanup(0);
    assert!(!manager.available("02:00:00:00:00:02", ip));
    drop(manager);
    clock.reboot(false);
    let manager = controlled(&config, &lan, store.clone(), &clock).await;
    let guard = manager.guards[&id].clone();
    assert!(guard.degraded);
    assert_eq!(guard.deadline_ms, 3_660_000);
    assert!(!manager.available("02:00:00:00:00:02", ip));
    // Another daemon restart within this kernel must not restart the conservative duration.
    drop(manager);
    clock.update(99_999_999, 3_659_999);
    let mut manager = controlled(&config, &lan, store, &clock).await;
    assert!(!manager.available("02:00:00:00:00:02", ip));
    clock.update(0, 3_660_000);
    manager.cleanup(0);
    assert!(manager.available("02:00:00:00:00:02", ip));
}

#[tokio::test]
async fn shorter_renewal_preserves_the_longest_already_committed_ack_promise() {
    let (mut config, lan) = configuration();
    let store = Store::open(":memory:").await.unwrap();
    let clock = FakeClock::new(100);
    let mut manager = controlled(&config, &lan, store, &clock).await;
    let ip = acknowledge(&mut manager, 1, 100).await;
    let id = current_id(&manager, 1);
    config.lease = Duration::from_secs(60);
    let mut manager = manager.refresh(&config, &lan, 110).await.unwrap();
    clock.update(110, 110_000);
    let mut renew = request(1, MessageType::Request);
    renew.set_ciaddr(ip);
    manager.handle(&renew, 110).await.unwrap();
    let result = manager.revoke("02:00:00:00:00:01", &id).await.unwrap();
    assert_eq!(result.revoked.hold_until, 3761);
    assert_eq!(result.revoked.deadline_ms, 3_760_000);
}

#[tokio::test]
async fn lost_short_ack_keeps_address_occupied_in_memory_sql_and_views_until_long_deadline() {
    let (mut config, lan) = configuration();
    let store = Store::open(":memory:").await.unwrap();
    let clock = FakeClock::new(100);
    let mut manager = controlled(&config, &lan, store.clone(), &clock).await;
    let ip = acknowledge(&mut manager, 1, 100).await;
    let id = current_id(&manager, 1);
    config.lease = Duration::from_secs(60);
    clock.update(110, 110_000);
    let mut manager = manager.refresh(&config, &lan, 110).await.unwrap();
    let mut renew = request(1, MessageType::Request);
    renew.set_ciaddr(ip);
    // Persist ACK intent, then lose the response: the client still holds its hour lease.
    let lost_ack = manager.handle(&renew, 110).await.unwrap().unwrap();
    assert!(matches!(
        lost_ack.opts().get(OptionCode::AddressLeaseTime),
        Some(DhcpOption::AddressLeaseTime(60))
    ));
    drop(lost_ack);
    clock.update(171, 171_000);
    manager.cleanup(171);
    assert_eq!(manager.active_leases(171), 1);
    let view = manager.view(10).unwrap();
    assert_eq!(view.pool.active_dynamic, 1);
    assert_eq!(view.pool.unavailable_unique_ips, 1);
    assert_eq!(view.items[0].expires_at, Some(170));
    assert_eq!(view.items[0].hold_until, Some(3700));
    assert!(view.items[0].can_revoke);
    assert_eq!(current_id(&manager, 1), id);
    assert_eq!(
        store
            .load_dhcp_leases(&clock.sample().unwrap())
            .await
            .unwrap()
            .len(),
        1
    );
    // The legacy persistence helper must not purge ACK-backed occupancy by UTC.
    assert!(
        store
            .upsert_lease(&Lease {
                lan_id: DEFAULT_LAN_ID.into(),
                mac: "02:00:00:00:00:03".into(),
                ip,
                hostname: None,
                updated_at: 171,
                expires_at: 231,
            })
            .await
            .is_err()
    );

    let mut thief = request(2, MessageType::Request);
    thief.set_ciaddr(ip);
    assert_eq!(
        message_type(&manager.handle(&thief, 171).await.unwrap().unwrap()),
        MessageType::Nak
    );
    // Committing an unrelated client's ACK must not SQL-delete the older long promise.
    assert_ne!(acknowledge(&mut manager, 2, 171).await, ip);
    assert_eq!(store.all_lan_leases(DEFAULT_LAN_ID).await.unwrap().len(), 2);
    assert_eq!(
        store.dhcp_identities(DEFAULT_LAN_ID).await.unwrap().len(),
        2
    );
    drop(manager);
    let mut manager = controlled(&config, &lan, store.clone(), &clock).await;
    assert_eq!(current_id(&manager, 1), id);
    assert!(!manager.available("02:00:00:00:00:03", ip));

    // At the monotonic boundary, a backward UTC jump must not delay SQL reuse.
    clock.update(0, 3_700_000);
    assert_eq!(manager.view(10).unwrap().pool.active_dynamic, 0);
    assert!(
        store
            .load_dhcp_leases(&clock.sample().unwrap())
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(acknowledge(&mut manager, 3, 0).await, ip);
    assert_eq!(store.all_lan_leases(DEFAULT_LAN_ID).await.unwrap().len(), 1);
    assert_eq!(
        store.dhcp_identities(DEFAULT_LAN_ID).await.unwrap().len(),
        1
    );
}

#[tokio::test]
async fn ack_occupancy_ignores_utc_jumps_and_survives_same_boot_database_reopen() {
    let (config, lan) = configuration();
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("lease-clock.db");
    let store = Store::open(&path).await.unwrap();
    let clock = FakeClock::new(100);
    let mut manager = controlled(&config, &lan, store.clone(), &clock).await;
    let ip = acknowledge(&mut manager, 1, 100).await;
    let id = current_id(&manager, 1);
    for (wall, monotonic) in [(99_999_999, 101_000), (0, 102_000)] {
        clock.update(wall, monotonic);
        manager.cleanup(wall);
        assert_eq!(manager.active_leases(wall), 1);
        assert_eq!(manager.view(10).unwrap().pool.active_dynamic, 1);
        assert_eq!(
            store
                .load_dhcp_leases(&clock.sample().unwrap())
                .await
                .unwrap()
                .len(),
            1
        );
        assert!(!manager.available("02:00:00:00:00:02", ip));
    }
    drop(manager);
    drop(store);
    clock.update(99_999_999, 3_699_999);
    let store = Store::open(&path).await.unwrap();
    let mut manager = controlled(&config, &lan, store.clone(), &clock).await;
    assert_eq!(current_id(&manager, 1), id);
    assert!(!manager.available("02:00:00:00:00:02", ip));
    clock.update(0, 3_700_000);
    assert_eq!(acknowledge(&mut manager, 2, 0).await, ip);
    assert_eq!(store.all_lan_leases(DEFAULT_LAN_ID).await.unwrap().len(), 1);
}

#[tokio::test]
async fn cross_boot_ack_recovery_uses_trusted_utc_or_one_conservative_full_duration() {
    for trusted in [true, false] {
        let (mut config, lan) = configuration();
        let store = Store::open(":memory:").await.unwrap();
        let clock = FakeClock::new(100);
        let mut manager = controlled(&config, &lan, store.clone(), &clock).await;
        let ip = acknowledge(&mut manager, 1, 100).await;
        let id = current_id(&manager, 1);
        // A short persisted lease must not truncate the conservative duration either.
        config.lease = Duration::from_secs(60);
        clock.update(110, 110_000);
        let mut manager = manager.refresh(&config, &lan, 110).await.unwrap();
        let mut renew = request(1, MessageType::Request);
        renew.set_ciaddr(ip);
        drop(manager.handle(&renew, 110).await.unwrap());
        drop(manager);
        clock.update(if trusted { 200 } else { 99_999_999 }, 200_000);
        clock.reboot(trusted);
        assert_eq!(
            store
                .load_dhcp_leases(&clock.sample().unwrap())
                .await
                .unwrap()
                .len(),
            1
        );
        let manager = controlled(&config, &lan, store.clone(), &clock).await;
        let deadline = if trusted { 3_501_000 } else { 3_660_000 };
        assert_eq!(
            manager.identities["02:00:00:00:00:01"].ack_deadline_ms,
            deadline
        );
        assert_eq!(current_id(&manager, 1), id);
        assert!(!manager.available("02:00:00:00:00:02", ip));
        drop(manager);
        // A daemon restart in the recovered boot must keep the persisted deadline.
        clock.update(0, deadline - 1);
        let mut manager = controlled(&config, &lan, store.clone(), &clock).await;
        assert_eq!(
            manager.identities["02:00:00:00:00:01"].ack_deadline_ms,
            deadline
        );
        assert_eq!(manager.view(10).unwrap().pool.active_dynamic, 1);
        assert_eq!(
            store
                .load_dhcp_leases(&clock.sample().unwrap())
                .await
                .unwrap()
                .len(),
            1
        );
        assert!(!manager.available("02:00:00:00:00:02", ip));
        clock.update(0, deadline);
        assert_eq!(acknowledge(&mut manager, 2, 0).await, ip);
        assert_eq!(
            store.dhcp_identities(DEFAULT_LAN_ID).await.unwrap().len(),
            1
        );
    }
}

#[tokio::test]
async fn trusted_cross_boot_recovery_reclaims_an_expired_longest_ack() {
    let (config, lan) = configuration();
    let store = Store::open(":memory:").await.unwrap();
    let clock = FakeClock::new(100);
    let mut manager = controlled(&config, &lan, store.clone(), &clock).await;
    let ip = acknowledge(&mut manager, 1, 100).await;
    drop(manager);
    clock.update(3701, 3_701_000);
    clock.reboot(true);
    let mut manager = controlled(&config, &lan, store.clone(), &clock).await;
    assert_eq!(manager.view(10).unwrap().pool.active_dynamic, 0);
    assert!(
        store
            .all_lan_leases(DEFAULT_LAN_ID)
            .await
            .unwrap()
            .is_empty()
    );
    assert!(
        store
            .dhcp_identities(DEFAULT_LAN_ID)
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(acknowledge(&mut manager, 2, 3701).await, ip);
}

#[tokio::test]
async fn occupied_shortened_lease_can_still_be_revoked_after_its_latest_utc_expiry() {
    let (mut config, lan) = configuration();
    let store = Store::open(":memory:").await.unwrap();
    let clock = FakeClock::new(100);
    let mut manager = controlled(&config, &lan, store.clone(), &clock).await;
    let ip = acknowledge(&mut manager, 1, 100).await;
    let id = current_id(&manager, 1);
    config.lease = Duration::from_secs(60);
    clock.update(110, 110_000);
    let mut manager = manager.refresh(&config, &lan, 110).await.unwrap();
    let mut renew = request(1, MessageType::Request);
    renew.set_ciaddr(ip);
    manager.handle(&renew, 110).await.unwrap();
    clock.update(171, 171_000);
    let result = manager.revoke("02:00:00:00:00:01", &id).await.unwrap();
    assert_eq!(result.revoked.deadline_ms, 3_760_000);
    assert_eq!(manager.view(10).unwrap().pool.held_by_guards, 1);
    assert!(
        store
            .all_lan_leases(DEFAULT_LAN_ID)
            .await
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn socket_owner_serializes_renew_ack_and_revoke_and_keeps_old_address_guarded() {
    let (config, lan) = configuration();
    let store = Store::open(":memory:").await.unwrap();
    let now = unix_now().unwrap();
    let mut manager = LeaseManager::new_at(&config, &lan, store.clone(), now)
        .await
        .unwrap();
    let ip = acknowledge(&mut manager, 1, now).await;
    let id = current_id(&manager, 1);
    let mut service = DhcpService {
        interface: lan.interface.clone(),
        manager,
        management: None,
    };
    let handle = service.management_handle();
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = socket.local_addr().unwrap();
    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port = client.local_addr().unwrap().port();
    let (stop, shutdown) = watch::channel(false);
    let task = tokio::spawn(async move {
        service
            .serve_inner(socket, shutdown, Some(port), None, None)
            .await
    });
    let mut renew = request(1, MessageType::Request);
    renew.set_ciaddr(ip);
    client
        .send_to(&encode_packet(&renew).unwrap(), address)
        .await
        .unwrap();
    let result = handle.revoke("02:00:00:00:00:01", &id).await.unwrap();
    let mut buffer = [0; 4096];
    let (n, _) = tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut buffer))
        .await
        .unwrap()
        .unwrap();
    let reply = decode_packet(&buffer[..n]).unwrap();
    assert!(matches!(
        message_type(&reply),
        MessageType::Ack | MessageType::Nak
    ));
    // Whichever request was first, every formed ACK was included in the persistent guard.
    assert!(result.revoked.hold_until >= now + 3660);
    assert!(store.load_leases(now).await.unwrap().is_empty());
    let view = handle.snapshot(100).await.unwrap();
    assert_eq!(view.pool.held_by_guards, 1);
    let mut other = request(2, MessageType::Request);
    other.set_ciaddr(ip);
    client
        .send_to(&encode_packet(&other).unwrap(), address)
        .await
        .unwrap();
    let (n, _) = tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut buffer))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        message_type(&decode_packet(&buffer[..n]).unwrap()),
        MessageType::Nak
    );
    stop.send(true).unwrap();
    task.await.unwrap().unwrap();
    assert!(handle.snapshot(100).await.is_err());
}

fn multi_lan_configuration(index: u8) -> (DhcpConfig, LanConfig) {
    let (mut config, mut lan) = configuration();
    config.range = [
        Ipv4Addr::new(10, index, 0, 100),
        Ipv4Addr::new(10, index, 0, 101),
    ];
    lan.interface = format!("test{index}");
    lan.address = Ipv4Net::new(Ipv4Addr::new(10, index, 0, 1), 24).unwrap();
    (config, lan)
}

async fn controlled_lan(
    name: &str,
    config: &DhcpConfig,
    lan: &LanConfig,
    store: Store,
    clock: &FakeClock,
) -> LeaseManager {
    LeaseManager::new_for_lan_with_clock(name, config, lan, store, Arc::new(clock.clone()))
        .await
        .unwrap()
}

#[tokio::test]
async fn multi_lan_same_mac_ack_and_reopen_restore_each_network_independently() {
    let (home_config, home_lan) = multi_lan_configuration(0);
    let (guest_config, guest_lan) = multi_lan_configuration(1);
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("two-lans.db");
    let store = Store::open(&path).await.unwrap();
    let home_clock = FakeClock::new(100);
    let guest_clock = FakeClock::new(100);
    let mut home = controlled_lan(
        DEFAULT_LAN_ID,
        &home_config,
        &home_lan,
        store.clone(),
        &home_clock,
    )
    .await;
    let mut guest = controlled_lan(
        "guest",
        &guest_config,
        &guest_lan,
        store.clone(),
        &guest_clock,
    )
    .await;
    let (home_ip, guest_ip) = tokio::join!(
        acknowledge(&mut home, 1, 100),
        acknowledge(&mut guest, 1, 100),
    );
    assert_eq!(home_ip, home_config.range[0]);
    assert_eq!(guest_ip, guest_config.range[0]);
    assert_ne!(home_ip, guest_ip);
    let home_id = current_id(&home, 1);
    let guest_id = current_id(&guest, 1);
    assert_ne!(home_id, guest_id);
    let durable = store.load_leases(101).await.unwrap();
    assert_eq!(durable.len(), 2);
    assert_eq!(durable[0].mac, durable[1].mac);
    assert_eq!(
        store.load_lan_leases(DEFAULT_LAN_ID, 101).await.unwrap()[0].ip,
        home_ip
    );
    assert_eq!(
        store.load_lan_leases("guest", 101).await.unwrap()[0].ip,
        guest_ip
    );
    drop(home);
    drop(guest);
    drop(store);

    home_clock.update(200, 200_000);
    guest_clock.update(200, 200_000);
    let store = Store::open(&path).await.unwrap();
    // Restore the new LAN first: it must not consume or discard legacy/default rows.
    let mut guest = controlled_lan(
        "guest",
        &guest_config,
        &guest_lan,
        store.clone(),
        &guest_clock,
    )
    .await;
    assert_eq!(
        store.load_lan_leases(DEFAULT_LAN_ID, 200).await.unwrap()[0].ip,
        home_ip
    );
    let mut home = controlled_lan(
        DEFAULT_LAN_ID,
        &home_config,
        &home_lan,
        store.clone(),
        &home_clock,
    )
    .await;
    assert_eq!(current_id(&home, 1), home_id);
    assert_eq!(current_id(&guest, 1), guest_id);
    assert_eq!(home.active_leases(200), 1);
    assert_eq!(guest.active_leases(200), 1);
    for (manager, ip, gateway) in [
        (&mut home, home_ip, home_lan.address.addr()),
        (&mut guest, guest_ip, guest_lan.address.addr()),
    ] {
        let mut renew = request(1, MessageType::Request);
        renew.set_ciaddr(ip);
        let ack = manager.handle(&renew, 201).await.unwrap().unwrap();
        assert_eq!(message_type(&ack), MessageType::Ack);
        assert_eq!(ack.yiaddr(), ip);
        assert!(
            matches!(ack.opts().get(OptionCode::Router), Some(DhcpOption::Router(addresses)) if addresses == &vec![gateway])
        );
        assert!(
            matches!(ack.opts().get(OptionCode::DomainNameServer), Some(DhcpOption::DomainNameServer(addresses)) if addresses == &vec![gateway])
        );
    }
    assert_eq!(store.load_leases(201).await.unwrap().len(), 2);
}

#[tokio::test]
async fn multi_lan_release_and_decline_preserve_other_network_lease_and_identity() {
    let (home_config, home_lan) = multi_lan_configuration(0);
    let (guest_config, guest_lan) = multi_lan_configuration(1);
    let store = Store::open(":memory:").await.unwrap();
    let clock = FakeClock::new(100);
    let mut home = controlled_lan(
        DEFAULT_LAN_ID,
        &home_config,
        &home_lan,
        store.clone(),
        &clock,
    )
    .await;
    let mut guest = controlled_lan("guest", &guest_config, &guest_lan, store.clone(), &clock).await;
    let home_ip = acknowledge(&mut home, 1, 100).await;
    let guest_ip = acknowledge(&mut guest, 1, 100).await;
    let guest_id = current_id(&guest, 1);
    let guest_rows = store.load_lan_leases("guest", 100).await.unwrap();
    let mut release = request(1, MessageType::Release);
    release.set_ciaddr(home_ip);
    release
        .opts_mut()
        .insert(DhcpOption::ServerIdentifier(home_lan.address.addr()));
    home.handle(&release, 110).await.unwrap();
    assert!(
        store
            .load_lan_leases(DEFAULT_LAN_ID, 100)
            .await
            .unwrap()
            .is_empty()
    );
    assert!(
        store
            .dhcp_identities(DEFAULT_LAN_ID)
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        store.load_lan_leases("guest", 100).await.unwrap(),
        guest_rows
    );
    assert_eq!(current_id(&guest, 1), guest_id);

    clock.update(111, 111_000);
    let reacquired = acknowledge(&mut home, 1, 111).await;
    let mut decline = request(1, MessageType::Decline);
    decline
        .opts_mut()
        .insert(DhcpOption::RequestedIpAddress(reacquired));
    decline
        .opts_mut()
        .insert(DhcpOption::ServerIdentifier(home_lan.address.addr()));
    home.handle(&decline, 113).await.unwrap();
    assert!(
        store
            .load_lan_leases(DEFAULT_LAN_ID, 100)
            .await
            .unwrap()
            .is_empty()
    );
    assert!(
        store
            .dhcp_identities(DEFAULT_LAN_ID)
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        store.load_lan_leases("guest", 100).await.unwrap(),
        guest_rows
    );
    assert_eq!(
        store.dhcp_identities("guest").await.unwrap()[0].1.lease_id,
        guest_id
    );
    let restored = controlled_lan("guest", &guest_config, &guest_lan, store, &clock).await;
    assert_eq!(restored.leases["02:00:00:00:00:01"].ip, guest_ip);
    assert_eq!(current_id(&restored, 1), guest_id);
}

#[tokio::test]
async fn multi_lan_revoke_static_binding_guard_and_expiration_remain_scoped() {
    let (mut home_config, home_lan) = multi_lan_configuration(0);
    let (mut guest_config, guest_lan) = multi_lan_configuration(1);
    home_config.lease = Duration::from_secs(60);
    guest_config.static_leases.push(StaticLease {
        egress: None,
        mac: "02:00:00:00:00:01".into(),
        ip: guest_config.range[0],
    });
    let store = Store::open(":memory:").await.unwrap();
    let home_clock = FakeClock::new(100);
    let guest_clock = FakeClock::new(100);
    let mut home = controlled_lan(
        DEFAULT_LAN_ID,
        &home_config,
        &home_lan,
        store.clone(),
        &home_clock,
    )
    .await;
    let mut guest = controlled_lan(
        "guest",
        &guest_config,
        &guest_lan,
        store.clone(),
        &guest_clock,
    )
    .await;
    let home_ip = acknowledge(&mut home, 1, 100).await;
    acknowledge(&mut guest, 1, 100).await;
    acknowledge(&mut guest, 2, 100).await;
    let home_id = current_id(&home, 1);
    let guest_id = current_id(&guest, 1);
    let guest_guard_id = current_id(&guest, 2);
    let guest_rows = store.load_lan_leases("guest", 100).await.unwrap();
    let view = guest.view(10).unwrap();
    let static_rows: Vec<_> = view.items.iter().filter(|row| row.static_binding).collect();
    assert_eq!(static_rows.len(), 1);
    assert_eq!(static_rows[0].kind, "lease");
    assert!(static_rows[0].expires_at.is_some());
    assert!(!static_rows[0].can_revoke);
    assert_eq!(view.pool.reserved_in_pool, 1);
    assert_eq!(view.pool.active_static_in_pool, 1);
    assert!(
        home.revoke("02:00:00:00:00:01", &guest_id)
            .await
            .unwrap_err()
            .to_string()
            .contains("lease_conflict")
    );
    assert!(
        guest
            .revoke("02:00:00:00:00:01", &guest_id)
            .await
            .unwrap_err()
            .to_string()
            .contains("lease_static")
    );
    assert!(
        home.revoke_with_effect(
            "02:00:00:00:00:01",
            &home_id,
            Some(Box::new(|_| anyhow::bail!("audit rejected")))
        )
        .await
        .is_err()
    );
    assert_eq!(
        store
            .load_lan_leases(DEFAULT_LAN_ID, 100)
            .await
            .unwrap()
            .len(),
        1
    );
    assert!(store.dhcp_guards(DEFAULT_LAN_ID).await.unwrap().is_empty());
    assert_eq!(
        store.load_lan_leases("guest", 100).await.unwrap(),
        guest_rows
    );

    let revoked = home.revoke("02:00:00:00:00:01", &home_id).await.unwrap();
    assert_eq!(revoked.revoked.lan_id, DEFAULT_LAN_ID);
    assert!(
        store
            .load_lan_leases(DEFAULT_LAN_ID, 100)
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        store.load_lan_leases("guest", 100).await.unwrap(),
        guest_rows
    );
    guest
        .revoke("02:00:00:00:00:02", &guest_guard_id)
        .await
        .unwrap();
    assert_eq!(store.dhcp_guards(DEFAULT_LAN_ID).await.unwrap().len(), 1);
    assert_eq!(store.dhcp_guards("guest").await.unwrap().len(), 1);
    assert_eq!(current_id(&guest, 1), guest_id);

    // A newly bound static address must still honor this LAN's prior ACK guard.
    home_config.static_leases.push(StaticLease {
        egress: None,
        mac: "02:00:00:00:00:01".into(),
        ip: home_ip,
    });
    home = home.refresh(&home_config, &home_lan, 102).await.unwrap();
    assert!(
        home.handle(&request(1, MessageType::Discover), 103)
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(home.view(100).unwrap().pool.held_by_guards, 1);
    let guest_static = store.load_lan_leases("guest", 100).await.unwrap();
    // Advancing one actor must not delete another actor's lease/guard records.
    home_clock.update(4000, 4_000_000);
    let offer = home
        .handle(&request(1, MessageType::Discover), 4000)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(offer.yiaddr(), home_ip);
    assert!(store.dhcp_guards(DEFAULT_LAN_ID).await.unwrap().is_empty());
    let guest_guards = store.dhcp_guards("guest").await.unwrap();
    assert_eq!(guest_guards.len(), 1);
    assert_eq!(guest_guards[0].lease_id, guest_guard_id);
    assert_eq!(
        store.load_lan_leases("guest", 100).await.unwrap(),
        guest_static
    );
    let restored = controlled_lan("guest", &guest_config, &guest_lan, store, &guest_clock).await;
    assert_eq!(current_id(&restored, 1), guest_id);
    assert_eq!(restored.guards.len(), 1);
    assert_eq!(restored.view(100).unwrap().pool.active_static_in_pool, 1);
}

#[tokio::test]
async fn multi_lan_snapshot_budget_keeps_all_pools_and_handle_revoke_is_scoped() {
    let (home_config, home_lan) = multi_lan_configuration(0);
    let (guest_config, guest_lan) = multi_lan_configuration(1);
    let store = Store::open(":memory:").await.unwrap();
    let clock = FakeClock::new(100);
    let mut home = controlled_lan(
        DEFAULT_LAN_ID,
        &home_config,
        &home_lan,
        store.clone(),
        &clock,
    )
    .await;
    let mut guest = controlled_lan("guest", &guest_config, &guest_lan, store.clone(), &clock).await;
    acknowledge(&mut home, 1, 100).await;
    acknowledge(&mut home, 2, 100).await;
    acknowledge(&mut guest, 1, 100).await;
    acknowledge(&mut guest, 2, 100).await;
    let home_id = current_id(&home, 1);
    let guest_id = current_id(&guest, 1);
    let home_rows = store.load_lan_leases(DEFAULT_LAN_ID, 100).await.unwrap();
    let (stop, shutdown) = watch::channel(false);
    let mut handles = std::collections::BTreeMap::new();
    let mut tasks = Vec::new();
    for (name, manager) in [(DEFAULT_LAN_ID, home), ("guest", guest)] {
        let mut service = DhcpService {
            interface: format!("test-{name}"),
            manager,
            management: None,
        };
        handles.insert(name.to_owned(), service.management_handle());
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        tasks.push(tokio::spawn(service.serve(socket, shutdown.clone())));
    }
    let aggregate = DhcpHandle::aggregate(handles);
    tokio::time::timeout(Duration::from_secs(3), async {
        let views = aggregate.snapshot_all(3).await.unwrap();
        assert_eq!(views.len(), 2);
        assert_eq!(views.iter().map(|view| view.items.len()).sum::<usize>(), 3);
        assert_eq!(views[0].lan_id, DEFAULT_LAN_ID);
        assert_eq!(views[0].items.len(), 2);
        assert!(!views[0].truncated);
        assert_eq!(views[1].lan_id, "guest");
        assert_eq!(views[1].items.len(), 1);
        assert!(views[1].truncated);
        assert!(
            views
                .iter()
                .all(|view| view.total == 2 && view.pool.active_dynamic == 2)
        );
        let empty = aggregate.snapshot_all(0).await.unwrap();
        assert_eq!(empty.len(), 2);
        assert!(empty.iter().all(|view| view.items.is_empty()
            && view.truncated
            && view.total == 2
            && view.pool.active_dynamic == 2));
        let full = aggregate.snapshot_all(4).await.unwrap();
        assert_eq!(full.iter().map(|view| view.items.len()).sum::<usize>(), 4);
        assert!(full.iter().all(|view| !view.truncated));
        assert!(
            aggregate
                .revoke("02:00:00:00:00:01", &home_id)
                .await
                .unwrap_err()
                .to_string()
                .contains("lan_required")
        );
        let guest_handle = aggregate.lan("guest").unwrap();
        assert!(
            guest_handle
                .revoke("02:00:00:00:00:01", &home_id)
                .await
                .unwrap_err()
                .to_string()
                .contains("lease_conflict")
        );
        guest_handle
            .revoke("02:00:00:00:00:01", &guest_id)
            .await
            .unwrap();
        assert_eq!(
            store.load_lan_leases(DEFAULT_LAN_ID, 100).await.unwrap(),
            home_rows
        );
        assert_eq!(
            store.dhcp_identities(DEFAULT_LAN_ID).await.unwrap().len(),
            2
        );
        assert_eq!(store.dhcp_guards("guest").await.unwrap()[0].lan_id, "guest");
        assert!(store.dhcp_guards(DEFAULT_LAN_ID).await.unwrap().is_empty());
        assert_eq!(
            aggregate
                .lan(DEFAULT_LAN_ID)
                .unwrap()
                .snapshot(10)
                .await
                .unwrap()
                .pool
                .active_dynamic,
            2
        );
        assert_eq!(
            guest_handle.snapshot(10).await.unwrap().pool.held_by_guards,
            1
        );
    })
    .await
    .unwrap();
    stop.send(true).unwrap();
    for task in tasks {
        tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
    }
    assert!(aggregate.snapshot_all(10).await.is_err());
}
