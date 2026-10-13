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
    let ack = manager
        .handle(&selecting(client, offer.yiaddr()), now + 1)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(message_type(&ack), MessageType::Ack);
    ack.yiaddr()
}

#[tokio::test]
async fn handshake_encodes_config_and_persists_before_ack() {
    let (config, lan) = configuration();
    let store = Store::open(":memory:").await.unwrap();
    let mut manager = LeaseManager::new_at(&config, &lan, store.clone(), 100)
        .await
        .unwrap();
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
        mac: "02:00:00:00:00:01".into(),
        ip: config.range[0],
    });
    config.static_leases.push(StaticLease {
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
    let mut manager = LeaseManager::new_at(&config, &lan, store, 100)
        .await
        .unwrap();
    let ip = acknowledge(&mut manager, 1, 100).await;
    drop(manager);
    let reopened = Store::open(&path).await.unwrap();
    let mut manager = LeaseManager::new_at(&config, &lan, reopened.clone(), 200)
        .await
        .unwrap();
    let mut reboot = request(1, MessageType::Request);
    reboot.opts_mut().insert(DhcpOption::RequestedIpAddress(ip));
    assert_eq!(
        message_type(&manager.handle(&reboot, 200).await.unwrap().unwrap()),
        MessageType::Ack
    );
    let mut renew = request(1, MessageType::Request);
    renew.set_ciaddr(ip);
    let response = manager.handle(&renew, 300).await.unwrap().unwrap();
    assert_eq!(message_type(&response), MessageType::Ack);
    assert_eq!(
        response_destination(&renew, &response),
        SocketAddrV4::new(ip, 68).into()
    );
    assert_eq!(reopened.load_leases(300).await.unwrap()[0].expires_at, 3900);
    drop(manager);
    let mut manager = LeaseManager::new_at(&config, &lan, reopened, 4000)
        .await
        .unwrap();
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
async fn changed_reservations_drop_incompatible_restored_leases() {
    let (mut config, lan) = configuration();
    let store = Store::open(":memory:").await.unwrap();
    let mut manager = LeaseManager::new_at(&config, &lan, store.clone(), 100)
        .await
        .unwrap();
    let ip = acknowledge(&mut manager, 1, 100).await;
    drop(manager);
    config.static_leases.push(StaticLease {
        mac: "02:00:00:00:00:02".into(),
        ip,
    });
    let mut manager = LeaseManager::new_at(&config, &lan, store.clone(), 200)
        .await
        .unwrap();
    assert!(store.load_leases(200).await.unwrap().is_empty());
    assert_eq!(acknowledge(&mut manager, 2, 200).await, ip);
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
async fn acknowledged_updates_reject_invalid_apply_valid_and_skip_canceled_commands() {
    let (config, lan) = configuration();
    let store = Store::open(":memory:").await.unwrap();
    let mut manager = LeaseManager::new_at(&config, &lan, store.clone(), unix_now().unwrap())
        .await
        .unwrap();
    acknowledge(&mut manager, 1, unix_now().unwrap()).await;
    let mut service = DhcpService {
        interface: lan.interface.clone(),
        manager,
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
    command_tx
        .send(DhcpUpdate {
            config: invalid,
            lan: lan.clone(),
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
    command_tx
        .send(DhcpUpdate {
            config: updated,
            lan: lan.clone(),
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
    drop(result_rx);
    command_tx
        .send(DhcpUpdate {
            config: canceled,
            lan,
            result: result_tx,
        })
        .await
        .unwrap();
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
