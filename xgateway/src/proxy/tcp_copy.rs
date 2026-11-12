//! Tokio owns partial writes, backpressure and half-close handling. Bound the
//! extra memory if a larger copy buffer proves useful in business benchmarks.
use std::{
    io,
    sync::atomic::{AtomicUsize, Ordering::Relaxed},
};
use tokio::io::{AsyncRead, AsyncWrite, copy_bidirectional_with_sizes};

const BASE_SIZE: usize = 8192;
// SS2022 records hold up to 0xffff plaintext bytes. Receiving a complete
// record avoids splitting it into eight 8KiB downstream writes. Keep upload
// batches at the original size; symmetric larger buffers had mixed uplink
// results. Admission bounds extra payload capacity to less than 7MiB globally.
const DEFAULT_SIZES: (usize, usize) = (BASE_SIZE, 65_535);
const LARGE_LIMIT: usize = 128;
static BUDGET: BufferBudget = BufferBudget(AtomicUsize::new(0));
struct BufferBudget(AtomicUsize);
struct Permit<'a>(&'a BufferBudget);
impl BufferBudget {
    fn acquire(&self, requested: usize) -> (usize, Option<Permit<'_>>) {
        if requested <= BASE_SIZE {
            return (BASE_SIZE, None);
        }
        if self
            .0
            .try_update(Relaxed, Relaxed, |n| (n < LARGE_LIMIT).then_some(n + 1))
            .is_ok()
        {
            (requested, Some(Permit(self)))
        } else {
            (BASE_SIZE, None)
        }
    }
}
impl Drop for Permit<'_> {
    fn drop(&mut self) {
        self.0.0.fetch_sub(1, Relaxed);
    }
}
fn requested_sizes() -> (usize, usize) {
    #[cfg(feature = "benchmark-tcp")]
    {
        static SIZE: std::sync::LazyLock<(usize, usize)> = std::sync::LazyLock::new(|| {
            match std::env::var("XGATEWAY_BENCH_TCP_BUFFER").as_deref() {
                Ok("8192") => (BASE_SIZE, BASE_SIZE),
                Ok("asymmetric") => DEFAULT_SIZES,
                Ok("32768") => (32768, 32768),
                Ok("65535") => (65535, 65535),
                Ok("65536") => (65536, 65536),
                Err(std::env::VarError::NotPresent) => DEFAULT_SIZES,
                _ => panic!("benchmark TCP buffer must be 8192, 32768, 65535, or 65536"),
            }
        });
        *SIZE
    }
    #[cfg(not(feature = "benchmark-tcp"))]
    {
        DEFAULT_SIZES
    }
}
// Small request/response records must not wait behind an unacknowledged
// handshake record. Benchmark-only override allows an identical-binary A/B.
pub(super) fn nodelay_enabled() -> bool {
    #[cfg(feature = "benchmark-tcp")]
    {
        static ENABLED: std::sync::LazyLock<bool> = std::sync::LazyLock::new(
            || match std::env::var("XGATEWAY_BENCH_NODELAY").as_deref() {
                Ok("0") => false,
                Ok("1") | Err(std::env::VarError::NotPresent) => true,
                _ => panic!("benchmark NODELAY must be 0 or 1"),
            },
        );
        *ENABLED
    }
    #[cfg(not(feature = "benchmark-tcp"))]
    {
        true
    }
}

pub(super) async fn relay<A, B>(a: &mut A, b: &mut B) -> io::Result<(u64, u64)>
where
    A: AsyncRead + AsyncWrite + Unpin + ?Sized,
    B: AsyncRead + AsyncWrite + Unpin + ?Sized,
{
    let requested = requested_sizes();
    let (allowed, _permit) = BUDGET.acquire(requested.0.max(requested.1));
    let (upload, download) = if allowed == BASE_SIZE {
        (BASE_SIZE, BASE_SIZE)
    } else {
        requested
    };
    copy_bidirectional_with_sizes(a, b, upload, download).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn large_buffer_admission_is_bounded_and_released() {
        let budget = BufferBudget(AtomicUsize::new(0));
        let mut held = Vec::new();
        for _ in 0..LARGE_LIMIT {
            let (size, permit) = budget.acquire(32768);
            assert_eq!(size, 32768);
            held.push(permit.unwrap());
        }
        assert_eq!(budget.acquire(65536).0, BASE_SIZE);
        drop(held.pop());
        let (size, permit) = budget.acquire(65536);
        assert_eq!(size, 65536);
        drop(permit);
        drop(held);
        assert_eq!(budget.0.load(Relaxed), 0);
    }

    #[tokio::test]
    async fn bounded_relay_preserves_half_close_under_backpressure() {
        let (mut client, mut a) = tokio::io::duplex(61);
        let (mut b, mut server) = tokio::io::duplex(73);
        let copy = tokio::spawn(async move { relay(&mut a, &mut b).await.unwrap() });
        let response = tokio::spawn(async move {
            let mut request = Vec::new();
            server.read_to_end(&mut request).await.unwrap();
            assert_eq!(request, vec![3; 100_000]);
            server.write_all(&vec![7; 120_000]).await.unwrap();
            server.shutdown().await.unwrap();
        });
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            client.write_all(&vec![3; 100_000]).await.unwrap();
            client.shutdown().await.unwrap();
            let mut bytes = Vec::new();
            client.read_to_end(&mut bytes).await.unwrap();
            assert_eq!(bytes, vec![7; 120_000]);
            response.await.unwrap();
            assert_eq!(copy.await.unwrap(), (100_000, 120_000));
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn cancellation_releases_large_buffer_admission() {
        let budget = std::sync::Arc::new(BufferBudget(AtomicUsize::new(0)));
        let task_budget = budget.clone();
        let (ready, admitted) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(async move {
            let (_size, _permit) = task_budget.acquire(32768);
            ready.send(()).unwrap();
            std::future::pending::<()>().await;
        });
        admitted.await.unwrap();
        assert_eq!(budget.0.load(Relaxed), 1);
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        assert_eq!(budget.0.load(Relaxed), 0);
    }
}
