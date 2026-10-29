//! Health errors are persisted and exposed by the API. Keep the failing stage
//! and a useful, bounded cause without copying keys, URLs, or remote payloads.
use std::{fmt, io};

#[derive(Clone, Copy, Debug)]
pub(crate) enum TransportStage {
    NodeConfiguration,
    NodeConnect,
    NodeHandshake,
    DirectConnect,
    ProbeUrl,
    TlsConfiguration,
    TlsHandshake,
    ProbeRequest,
    ProbeResponse,
    ProbeStatus,
    Probe,
}

impl fmt::Display for TransportStage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::NodeConfiguration => "Shadowsocks node configuration",
            Self::NodeConnect => "Shadowsocks node DNS/TCP connection",
            Self::NodeHandshake => "Shadowsocks request header",
            Self::DirectConnect => "DIRECT destination DNS/TCP connection",
            Self::ProbeUrl => "health probe URL",
            Self::TlsConfiguration => "health destination TLS configuration",
            Self::TlsHandshake => "health destination TLS handshake",
            Self::ProbeRequest => "health HTTP request",
            Self::ProbeResponse => "health HTTP response through selected route",
            Self::ProbeStatus => "health HTTP status line",
            Self::Probe => "health probe",
        })
    }
}
impl std::error::Error for TransportStage {}

#[derive(Debug)]
pub(crate) enum ProbeResponseError {
    Status(u16),
    InvalidStatus,
}
impl fmt::Display for ProbeResponseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Status(status) => {
                write!(f, "health URL returned HTTP {status}; expected 200-399")
            }
            Self::InvalidStatus => f.write_str("health URL returned an invalid HTTP status line"),
        }
    }
}
impl std::error::Error for ProbeResponseError {}

pub(crate) fn health_error_message(error: &anyhow::Error) -> String {
    if crate::resources::is_local_resource_error(error) {
        return "local socket resources exhausted; health unchanged".into();
    }
    if let Some(response) = error.downcast_ref::<ProbeResponseError>() {
        return response.to_string();
    }
    let stage = error.downcast_ref::<TransportStage>();
    let mut reason = None;
    if error.is::<tokio::time::error::Elapsed>() {
        reason = Some("timed out");
    }
    for cause in error.chain() {
        // Some upstream errors erase the source type. Recognize only known
        // markers and emit fixed text, never any portion of the original.
        let text = cause.to_string();
        if text.starts_with("dns resolve ")
            || text.starts_with("failed to lookup address information")
        {
            reason = Some("DNS resolution failed");
            break;
        }
        if matches!(
            text.as_str(),
            "decrypt header chunk failed" | "decrypt data failed" | "decrypt length failed"
        ) {
            reason =
                Some("Shadowsocks response authentication failed; check cipher/key and server");
            break;
        }
        if text.starts_with("invalid timestamp ") {
            reason = Some("Shadowsocks response timestamp is outside the allowed clock window");
            break;
        }
        if text == "received TCP response header with unmatched salt" {
            reason = Some("Shadowsocks response does not match the request salt");
            break;
        }
        if text.starts_with("invalid stream type,") {
            reason = Some("Shadowsocks response has an invalid stream type");
            break;
        }
        if text.starts_with("header too short,") {
            reason = Some("Shadowsocks response header is incomplete");
            break;
        }
        if let Some(error) = cause.downcast_ref::<io::Error>() {
            let io_reason = match error.kind() {
                io::ErrorKind::ConnectionRefused => Some("connection refused"),
                io::ErrorKind::ConnectionReset
                    if matches!(stage, Some(TransportStage::ProbeResponse)) =>
                {
                    Some(
                        "connection reset before a response; the cause is unknown, check the SS server logs",
                    )
                }
                io::ErrorKind::ConnectionReset => Some("connection reset by peer"),
                io::ErrorKind::ConnectionAborted => Some("connection aborted"),
                io::ErrorKind::TimedOut => Some("timed out"),
                io::ErrorKind::UnexpectedEof => {
                    Some("connection closed before the response completed")
                }
                io::ErrorKind::BrokenPipe => Some("connection closed while sending"),
                io::ErrorKind::NetworkUnreachable => Some("network unreachable"),
                io::ErrorKind::HostUnreachable => Some("host unreachable"),
                io::ErrorKind::PermissionDenied => Some("permission denied"),
                io::ErrorKind::AddrNotAvailable => Some("local address unavailable"),
                _ => None,
            };
            reason = reason.or(io_reason);
        }
    }
    match (stage, reason) {
        (Some(stage), Some(reason)) => format!("{stage}: {reason}"),
        (Some(stage), None) => format!("{stage} failed"),
        (None, Some(reason)) => format!("node transport: {reason}"),
        (None, None) => "node transport failed (unclassified cause)".into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn public_errors_preserve_stage_and_safe_cause_without_raw_context() {
        let error = anyhow::Error::new(io::Error::from_raw_os_error(libc::ECONNREFUSED))
            .context("ss://secret-key@private-host/")
            .context(TransportStage::NodeConnect);
        assert_eq!(
            health_error_message(&error),
            "Shadowsocks node DNS/TCP connection: connection refused"
        );
        let error = anyhow::anyhow!("dns resolve private-host:8080 error: secret-password")
            .context(TransportStage::NodeConnect);
        assert_eq!(
            health_error_message(&error),
            "Shadowsocks node DNS/TCP connection: DNS resolution failed"
        );
        let error = anyhow::anyhow!("HTTP/1.1 403 secret-key arbitrary body")
            .context(ProbeResponseError::Status(403));
        assert_eq!(
            health_error_message(&error),
            "health URL returned HTTP 403; expected 200-399"
        );
        let error = anyhow::anyhow!("secret-key").context(TransportStage::TlsHandshake);
        assert_eq!(
            health_error_message(&error),
            "health destination TLS handshake failed"
        );
    }

    #[test]
    fn ss_protocol_failures_and_reset_are_classified_without_exposing_details() {
        for (message, expected) in [
            (
                "received TCP response header with unmatched salt",
                "Shadowsocks response does not match the request salt",
            ),
            (
                "invalid stream type, expecting 0x1, but found 0x0",
                "Shadowsocks response has an invalid stream type",
            ),
            (
                "header too short, expecting 42 bytes, but found 1 bytes",
                "Shadowsocks response header is incomplete",
            ),
        ] {
            let error = anyhow::Error::new(io::Error::other(message))
                .context(TransportStage::ProbeResponse);
            assert!(health_error_message(&error).ends_with(expected));
        }
        let error = anyhow::Error::new(io::Error::from_raw_os_error(libc::ECONNRESET))
            .context("secret key or private URL")
            .context(TransportStage::ProbeResponse);
        let message = health_error_message(&error);
        assert!(message.contains("cause is unknown"));
        assert!(!message.contains("secret"));
    }
}
