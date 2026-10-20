//! Exercise overlapping owners with an isolated budget. These are resource
//! lifecycle tests, not substitutes for the runtime's reload transaction tests.
use super::{Budgeted, FdBudget, FdClass, is_local_resource_error};
use std::{
    io::{self, Read, Write},
    net::{TcpListener, UdpSocket},
    os::unix::net::UnixStream,
    sync::Arc,
    time::Duration,
};

fn proxy_listener(budget: &Arc<FdBudget>) -> io::Result<Budgeted<TcpListener>> {
    let permit = budget.try_acquire(FdClass::Proxy, 1)?;
    Ok(Budgeted::new(TcpListener::bind(("127.0.0.1", 0))?, permit))
}

fn service_socket(budget: &Arc<FdBudget>, class: FdClass) -> io::Result<Budgeted<UdpSocket>> {
    let permit = budget.try_acquire(class, 1)?;
    Ok(Budgeted::new(UdpSocket::bind(("127.0.0.1", 0))?, permit))
}

// A socket pair provides two real descriptors to represent an admitted proxy
// connection. Both ends stay usable after the old listener is retired.
fn connection_pair(
    budget: &Arc<FdBudget>,
) -> io::Result<(Budgeted<UnixStream>, Budgeted<UnixStream>)> {
    let mut permits = budget.try_acquire(FdClass::Proxy, 2)?;
    let (left, right) = UnixStream::pair()?;
    left.set_write_timeout(Some(Duration::from_secs(1)))?;
    right.set_read_timeout(Some(Duration::from_secs(1)))?;
    let left_permit = permits.split_one();
    Ok((
        Budgeted::new(left, left_permit),
        Budgeted::new(right, permits),
    ))
}

fn assert_connection_usable(pair: &(Budgeted<UnixStream>, Budgeted<UnixStream>)) {
    let mut writer = pair.0.get_ref();
    let mut reader = pair.1.get_ref();
    writer.write_all(b"live").unwrap();
    let mut received = [0; 4];
    reader.read_exact(&mut received).unwrap();
    assert_eq!(&received, b"live");
}

#[test]
fn overlapping_generations_share_capacity_until_old_connections_finish() {
    let budget = FdBudget::with_capacity(6, 1, 1);
    let old_listener = proxy_listener(&budget).unwrap();
    let old_connection = connection_pair(&budget).unwrap();
    let dns = service_socket(&budget, FdClass::Dns).unwrap();
    let next_owner = budget.clone();
    let next_listener = proxy_listener(&next_owner).unwrap();

    assert_eq!(budget.snapshot().used_proxy, 4);
    assert_eq!(next_owner.snapshot().used_total, 5);
    assert!(connection_pair(&next_owner).is_err());
    let control = service_socket(&next_owner, FdClass::Control).unwrap();
    assert_eq!(budget.snapshot().used_total, 6);

    // Publishing a replacement listener does not give its generation a fresh
    // budget, and retiring the old listener must not release its live sessions.
    drop(old_listener);
    assert_eq!(next_owner.snapshot().used_proxy, 3);
    assert!(connection_pair(&next_owner).is_err());
    assert_connection_usable(&old_connection);

    drop(old_connection);
    let next_connection = connection_pair(&next_owner).unwrap();
    assert_connection_usable(&next_connection);
    assert_eq!(budget.snapshot().used_total, 5);
    assert_eq!(budget.snapshot().peak_used, 6);
    drop((next_connection, next_listener, dns, control));
    assert_eq!(budget.snapshot().used_total, 0);
}

fn prepare_replacement(
    budget: &Arc<FdBudget>,
) -> io::Result<(
    Budgeted<UdpSocket>,
    Budgeted<UdpSocket>,
    Budgeted<TcpListener>,
)> {
    let dns = service_socket(budget, FdClass::Dns)?;
    let control = service_socket(budget, FdClass::Control)?;
    let proxy = proxy_listener(budget)?;
    Ok((dns, control, proxy))
}

#[test]
fn failed_preparation_releases_only_the_new_generation_reservations() {
    let budget = FdBudget::with_capacity(5, 1, 1);
    let old_listener = proxy_listener(&budget).unwrap();
    let old_connection = connection_pair(&budget).unwrap();
    assert_eq!(budget.snapshot().used_total, 3);

    // DNS and control can bind, but the proxy reservation fails. Propagating
    // the error must close both newly created sockets and return their tickets.
    let error = prepare_replacement(&budget).unwrap_err();
    assert!(is_local_resource_error(&error.into()));
    let after = budget.snapshot();
    assert_eq!(after.used_total, 3);
    assert_eq!(after.used_proxy, 3);
    assert_eq!(after.used_dns, 0);
    assert_eq!(after.used_control, 0);
    assert_eq!(after.peak_used, 5);
    assert_connection_usable(&old_connection);

    let dns = service_socket(&budget, FdClass::Dns).unwrap();
    let control = service_socket(&budget, FdClass::Control).unwrap();
    assert_eq!(budget.snapshot().used_total, 5);
    drop((old_connection, old_listener, dns, control));
    assert_eq!(budget.snapshot().used_total, 0);
}

#[tokio::test]
async fn cancelled_preparation_returns_new_sockets_without_touching_old_connections() {
    let budget = FdBudget::with_capacity(6, 1, 1);
    let old_listener = proxy_listener(&budget).unwrap();
    let old_connection = connection_pair(&budget).unwrap();
    let preparing_budget = budget.clone();
    let (ready, prepared) = tokio::sync::oneshot::channel();
    let task = tokio::spawn(async move {
        let replacement = prepare_replacement(&preparing_budget).unwrap();
        ready.send(()).unwrap();
        std::future::pending::<()>().await;
        drop(replacement);
    });
    tokio::time::timeout(Duration::from_secs(2), prepared)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(budget.snapshot().used_total, 6);

    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());
    assert_eq!(budget.snapshot().used_total, 3);
    assert_eq!(budget.snapshot().used_dns, 0);
    assert_eq!(budget.snapshot().used_control, 0);
    assert_connection_usable(&old_connection);
    drop((old_connection, old_listener));
    assert_eq!(budget.snapshot().used_total, 0);
}
