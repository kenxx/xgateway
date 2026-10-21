use super::*;
use std::sync::atomic::{AtomicBool, Ordering};

#[test]
fn proxy_cannot_consume_dns_or_control_reservations() {
    let budget = FdBudget::with_capacity(20, 4, 2);
    let proxy = budget.try_acquire(FdClass::Proxy, 14).unwrap();
    assert!(budget.try_acquire(FdClass::Proxy, 1).is_err());
    let dns = budget.try_acquire(FdClass::Dns, 4).unwrap();
    assert!(budget.try_acquire(FdClass::Dns, 1).is_err());
    let control = budget.try_acquire(FdClass::Control, 2).unwrap();
    assert_eq!(budget.snapshot().used_total, 20);
    assert!(budget.try_acquire(FdClass::Control, 1).is_err());
    drop((proxy, dns, control));
    assert_eq!(budget.snapshot().used_total, 0);
}

#[test]
fn privileged_classes_borrow_only_unprotected_capacity() {
    for (class, other, amount, remaining) in [
        (FdClass::Dns, FdClass::Control, 18, 2),
        (FdClass::Control, FdClass::Dns, 16, 4),
    ] {
        let budget = FdBudget::with_capacity(20, 4, 2);
        let borrowed = budget.try_acquire(class, amount).unwrap();
        assert!(budget.try_acquire(class, 1).is_err());
        let protected = budget.try_acquire(other, remaining).unwrap();
        assert_eq!(budget.snapshot().used_total, 20);
        drop((borrowed, protected));
    }
}

#[test]
fn tcp_pair_is_atomic_and_split_preserves_accounting() {
    let budget = FdBudget::with_capacity(3, 0, 0);
    let mut pair = budget.try_acquire(FdClass::Proxy, 2).unwrap();
    assert!(budget.try_acquire(FdClass::Proxy, 2).is_err());
    assert_eq!(budget.snapshot().used_total, 2);
    let inbound = pair.split_one();
    assert_eq!(budget.snapshot().used_total, 2);
    drop(inbound);
    assert_eq!(budget.snapshot().used_total, 1);
    drop(pair);
    assert_eq!(budget.snapshot().used_total, 0);
}

#[tokio::test]
async fn cancellation_does_not_leave_a_waiter_reservation() {
    let budget = FdBudget::with_capacity(2, 0, 0);
    let held = budget.try_acquire(FdClass::Proxy, 2).unwrap();
    let waiter_budget = budget.clone();
    let waiter = tokio::spawn(async move { waiter_budget.acquire(FdClass::Proxy, 2).await });
    tokio::time::timeout(Duration::from_secs(1), async {
        while budget.snapshot().waits_total == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    waiter.abort();
    assert!(waiter.await.unwrap_err().is_cancelled());
    drop(held);
    let recovered = tokio::time::timeout(Duration::from_secs(1), budget.acquire(FdClass::Proxy, 2))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(budget.snapshot().used_total, 2);
    drop(recovered);
    assert_eq!(budget.snapshot().used_total, 0);
}

#[tokio::test]
async fn release_wakes_waiters_without_exceeding_shared_capacity() {
    let budget = FdBudget::with_capacity(8, 0, 0);
    let mut tasks = tokio::task::JoinSet::new();
    for _ in 0..64 {
        let budget = budget.clone();
        tasks.spawn(async move {
            let pair = budget.acquire(FdClass::Proxy, 2).await.unwrap();
            assert!(budget.snapshot().used_total <= 8);
            tokio::task::yield_now().await;
            drop(pair);
        });
    }
    tokio::time::timeout(Duration::from_secs(5), async {
        while let Some(result) = tasks.join_next().await {
            result.unwrap();
        }
    })
    .await
    .unwrap();
    assert_eq!(budget.snapshot().used_total, 0);
    assert!(budget.snapshot().peak_used <= 8);
}

#[tokio::test]
async fn impossible_listener_reservation_returns_instead_of_waiting_forever() {
    let budget = FdBudget::with_capacity(4, 2, 1);
    let result = tokio::time::timeout(Duration::from_secs(1), budget.acquire(FdClass::Proxy, 2))
        .await
        .unwrap();
    assert!(is_local_resource_error(&result.unwrap_err().into()));
}

#[test]
fn shared_socket_closes_before_its_reservation_is_released() {
    struct SocketLifetime {
        budget: Arc<FdBudget>,
        closed: Arc<AtomicBool>,
    }
    impl Drop for SocketLifetime {
        fn drop(&mut self) {
            assert_eq!(self.budget.snapshot().used_total, 1);
            self.closed.store(true, Ordering::Relaxed);
        }
    }
    let budget = FdBudget::with_capacity(2, 0, 0);
    let closed = Arc::new(AtomicBool::new(false));
    let socket = Arc::new(Budgeted::new(
        SocketLifetime {
            budget: budget.clone(),
            closed: closed.clone(),
        },
        budget.try_acquire(FdClass::Proxy, 1).unwrap(),
    ));
    let receiver = socket.clone();
    drop(socket);
    assert_eq!(budget.snapshot().used_total, 1);
    assert!(!closed.load(Ordering::Relaxed));
    drop(receiver);
    assert!(closed.load(Ordering::Relaxed));
    assert_eq!(budget.snapshot().used_total, 0);
}

#[test]
fn local_errors_survive_io_and_anyhow_wrappers() {
    for code in [libc::EMFILE, libc::ENFILE] {
        let error = stdio::Error::other(stdio::Error::from_raw_os_error(code));
        assert!(is_local_resource_error(
            &anyhow::Error::from(error).context("dial")
        ));
    }
    let budget = FdBudget::with_capacity(0, 0, 0);
    let error = budget.try_acquire(FdClass::Dns, 1).unwrap_err();
    assert!(is_local_resource_error(
        &anyhow::Error::from(error).context("DNS")
    ));
    assert!(!is_local_resource_error(
        &stdio::Error::from_raw_os_error(libc::ECONNREFUSED).into()
    ));
}

#[tokio::test(start_paused = true)]
async fn accept_backoff_is_bounded_and_survives_cancelled_waits() {
    let budget = FdBudget::with_capacity(4, 0, 0);
    let error = stdio::Error::from_raw_os_error(libc::EMFILE);
    for _ in 0..20 {
        budget.retry_accept(FdClass::Proxy, &error);
    }
    assert_eq!(budget.snapshot().emfile_total, 20);
    assert_eq!(budget.state.lock().unwrap().retry_ms[0], 1000);
    assert!(
        tokio::time::timeout(
            Duration::from_millis(100),
            budget.wait_retry(FdClass::Proxy)
        )
        .await
        .is_err()
    );
    // Cancellation of the previous wait does not erase the shared cooldown.
    assert!(
        tokio::time::timeout(
            Duration::from_millis(100),
            budget.wait_retry(FdClass::Proxy)
        )
        .await
        .is_err()
    );
    tokio::time::advance(Duration::from_secs(1)).await;
    budget.wait_retry(FdClass::Proxy).await;
    budget.accepted(FdClass::Proxy);
    assert_eq!(budget.state.lock().unwrap().retry_ms[0], 0);
}

#[tokio::test]
async fn idle_listeners_neither_hoard_tickets_nor_wake_themselves() {
    use futures::task::{ArcWake, waker};
    use std::future::Future;
    use std::sync::atomic::AtomicUsize;
    use std::task::{Context, Poll};
    struct WakeCount(AtomicUsize);
    impl ArcWake for WakeCount {
        fn wake_by_ref(value: &Arc<Self>) {
            value.0.fetch_add(1, Ordering::Relaxed);
        }
    }
    let budget = FdBudget::with_capacity(2, 0, 0);
    let wake = Arc::new(WakeCount(AtomicUsize::new(0)));
    let waker = waker(wake.clone());
    let mut cx = Context::from_waker(&waker);
    let mut listeners = Vec::new();
    for _ in 0..8 {
        listeners.push(tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap());
    }
    let mut pending = Vec::new();
    for listener in &listeners {
        let mut accept = Box::pin(super::io::accept_tcp_with_budget(
            listener,
            FdClass::Proxy,
            2,
            &budget,
        ));
        assert!(matches!(accept.as_mut().poll(&mut cx), Poll::Pending));
        pending.push(accept);
        assert_eq!(budget.snapshot().used_total, 0);
    }
    assert_eq!(wake.0.load(Ordering::Relaxed), 0);
    let client = tokio::net::TcpStream::connect(listeners[7].local_addr().unwrap())
        .await
        .unwrap();
    let accepted = tokio::time::timeout(Duration::from_secs(1), pending.pop().unwrap())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(budget.snapshot().used_total, 2);
    drop((accepted, client, pending));
    assert_eq!(budget.snapshot().used_total, 0);
}

#[tokio::test(start_paused = true)]
async fn accept_wait_rechecks_cooldown_extended_by_another_listener() {
    let budget = FdBudget::with_capacity(4, 0, 0);
    let error = stdio::Error::from_raw_os_error(libc::EMFILE);
    budget.retry_accept(FdClass::Proxy, &error);
    let waiting = budget.wait_retry(FdClass::Proxy);
    tokio::pin!(waiting);
    assert!(futures::poll!(&mut waiting).is_pending());
    tokio::time::advance(Duration::from_millis(40)).await;
    budget.retry_accept(FdClass::Proxy, &error);
    tokio::time::advance(Duration::from_millis(20)).await;
    assert!(futures::poll!(&mut waiting).is_pending());
    tokio::time::advance(Duration::from_millis(100)).await;
    waiting.await;
}
