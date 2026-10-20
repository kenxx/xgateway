//! Error categories describe the failing boundary, independently of whether the
//! stream may be reused. Application errors always discard the current stream.
use anyhow::Result;
use std::{fmt, future::Future};
use tokio::time::{Instant, timeout_at};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum DnsFailure {
    ProxyConnect,
    ProxyIo,
    UpstreamIo,
    Tls,
    Http,
    Dns,
    Timeout,
}

impl fmt::Display for DnsFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::ProxyConnect => "DNS proxy connection failed",
            Self::ProxyIo => "DNS proxy I/O failed",
            Self::UpstreamIo => "DNS upstream I/O failed",
            Self::Tls => "DNS upstream TLS failed",
            Self::Http => "DNS upstream HTTP failed",
            Self::Dns => "DNS upstream response is invalid",
            Self::Timeout => "DNS query timed out",
        })
    }
}
impl std::error::Error for DnsFailure {}

pub(crate) fn is_timeout(error: &anyhow::Error) -> bool {
    error.is::<tokio::time::error::Elapsed>()
        || category(error) == Some(DnsFailure::Timeout)
        || error.chain().any(|cause| {
            cause
                .downcast_ref::<std::io::Error>()
                .is_some_and(|error| error.kind() == std::io::ErrorKind::TimedOut)
        })
}

pub(crate) fn category(error: &anyhow::Error) -> Option<DnsFailure> {
    error.downcast_ref::<DnsFailure>().copied()
}

pub(crate) fn classify(error: anyhow::Error, fallback: DnsFailure) -> anyhow::Error {
    if category(&error).is_some() {
        error
    } else {
        error.context(fallback)
    }
}

pub(crate) fn ensure_budget(deadline: Instant) -> Result<()> {
    if Instant::now() >= deadline {
        return Err(DnsFailure::Timeout.into());
    }
    Ok(())
}

pub(crate) async fn within_deadline<T>(
    deadline: Instant,
    future: impl Future<Output = Result<T>>,
) -> Result<T> {
    ensure_budget(deadline)?;
    timeout_at(deadline, future)
        .await
        .map_err(|error| anyhow::Error::new(error).context(DnsFailure::Timeout))?
}
