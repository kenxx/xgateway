//! DNS upstream addresses keep transport choice independent of client protocol.
use anyhow::{Context, Result, bail};
use std::net::{IpAddr, SocketAddr};

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum DnsProtocol {
    Udp,
    Tcp,
    Dot,
    Doh,
}

#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct DnsEndpoint {
    pub protocol: DnsProtocol,
    /// IP addresses are unbracketed; domain names are normalized to ASCII.
    pub host: String,
    pub port: u16,
    /// The original HTTPS authority is retained for HTTP and TLS verification.
    pub url: Option<reqwest::Url>,
    /// Bare IPs preserve the existing choice based on the downstream protocol.
    pub legacy: bool,
}

impl DnsEndpoint {
    pub fn parse(value: &str) -> Result<Self> {
        if value.is_empty() || value.chars().any(char::is_whitespace) {
            bail!("DNS upstream address must not be empty or contain whitespace");
        }
        if let Ok(ip) = value.parse::<IpAddr>() {
            return Ok(Self::legacy(SocketAddr::new(ip, 53)));
        }
        if let Ok(address) = value.parse::<SocketAddr>() {
            if address.port() == 0 {
                bail!("DNS upstream port must be nonzero");
            }
            return Ok(Self::legacy(address));
        }
        let (scheme, remainder) = value
            .split_once("://")
            .context("DNS upstream needs an IP address or udp://, tcp://, tls://, https:// URL")?;
        let (protocol, default_port) = match scheme.to_ascii_lowercase().as_str() {
            "udp" => (DnsProtocol::Udp, 53),
            "tcp" => (DnsProtocol::Tcp, 53),
            "tls" | "dot" => (DnsProtocol::Dot, 853),
            "https" => (DnsProtocol::Doh, 443),
            _ => bail!("unsupported DNS upstream protocol"),
        };
        let authority_end = remainder.find(['/', '?', '#']).unwrap_or(remainder.len());
        let authority = &remainder[..authority_end];
        let suffix = &remainder[authority_end..];
        if authority.is_empty() || authority.contains('@') || authority.contains('\\') {
            bail!("DNS upstream requires a host without URL credentials");
        }
        if protocol != DnsProtocol::Doh && !suffix.is_empty() {
            bail!("only DoH upstreams may include a path or query");
        }
        if suffix.contains('#') {
            bail!("DNS upstream URL fragments are not supported");
        }
        let (host, port) = parse_authority(authority, default_port)?;
        let url = if protocol == DnsProtocol::Doh {
            let mut url = reqwest::Url::parse(value).context("invalid DoH URL")?;
            let url_host = url.host_str().context("DoH URL has no host")?;
            if normalize_dns_host(url_host.trim_matches(['[', ']']))? != host {
                bail!("DoH URL must use an unambiguous hostname or IP address");
            }
            // A missing endpoint path uses the standard DNS-over-HTTPS path.
            if url.path().is_empty() || url.path() == "/" {
                url.set_path("/dns-query");
            }
            Some(url)
        } else {
            None
        };
        Ok(Self {
            protocol,
            host,
            port,
            url,
            legacy: false,
        })
    }

    fn legacy(address: SocketAddr) -> Self {
        Self {
            protocol: DnsProtocol::Udp,
            host: address.ip().to_string(),
            port: address.port(),
            url: None,
            legacy: true,
        }
    }

    pub fn socket_addr(&self) -> Option<SocketAddr> {
        self.host
            .parse::<IpAddr>()
            .ok()
            .map(|ip| SocketAddr::new(ip, self.port))
    }

    pub fn protocol_name(&self) -> &'static str {
        match self.protocol {
            DnsProtocol::Udp => "udp",
            DnsProtocol::Tcp => "tcp",
            DnsProtocol::Dot => "dot",
            DnsProtocol::Doh => "doh",
        }
    }

    pub fn effective_tcp(&self, downstream_tcp: bool) -> bool {
        if self.legacy {
            downstream_tcp
        } else {
            self.protocol != DnsProtocol::Udp
        }
    }

    /// Retry a truncated UDP answer against the same host and port using TCP.
    pub fn with_tcp(&self) -> Self {
        Self {
            protocol: DnsProtocol::Tcp,
            host: self.host.clone(),
            port: self.port,
            url: None,
            legacy: false,
        }
    }
}

fn parse_authority(authority: &str, default_port: u16) -> Result<(String, u16)> {
    let (host, port) = if let Some(ipv6) = authority.strip_prefix('[') {
        let (host, tail) = ipv6
            .split_once(']')
            .context("unterminated DNS IPv6 address")?;
        let ip = host
            .parse::<std::net::Ipv6Addr>()
            .context("invalid DNS IPv6 address")?;
        let port = if tail.is_empty() {
            default_port
        } else {
            parse_port(
                tail.strip_prefix(':')
                    .context("invalid DNS server authority")?,
            )?
        };
        (ip.to_string(), port)
    } else {
        let (host, port) = match authority.split_once(':') {
            Some((host, port)) => (host, parse_port(port)?),
            None => (authority, default_port),
        };
        (normalize_dns_host(host)?, port)
    };
    Ok((host, port))
}

fn parse_port(port: &str) -> Result<u16> {
    if port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
        bail!("DNS upstream port must be an integer in 1..65535");
    }
    let port = port
        .parse::<u16>()
        .context("DNS upstream port exceeds 65535")?;
    if port == 0 {
        bail!("DNS upstream port must be nonzero");
    }
    Ok(port)
}

/// Match bootstrap names and endpoint names using the same hostname rules.
pub fn normalize_dns_host(value: &str) -> Result<String> {
    if let Ok(ip) = value.parse::<IpAddr>() {
        return Ok(ip.to_string());
    }
    let host = idna::domain_to_ascii(value.strip_suffix('.').unwrap_or(value))
        .map_err(|_| anyhow::anyhow!("invalid DNS upstream hostname"))?
        .to_ascii_lowercase();
    if host.is_empty()
        || host.len() > 253
        || host.split('.').any(|label| {
            label.is_empty()
                || label.len() > 63
                || label.starts_with('-')
                || label.ends_with('-')
                || !label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
    {
        bail!("invalid DNS upstream hostname");
    }
    Ok(host)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_protocols_and_preserves_legacy_downstream_behavior() {
        for value in [
            "1.1.1.1",
            "1.1.1.1:5353",
            "2001:4860:4860::8888",
            "[::1]:5353",
        ] {
            let endpoint = DnsEndpoint::parse(value).unwrap();
            assert!(endpoint.legacy);
            assert!(!endpoint.effective_tcp(false));
            assert!(endpoint.effective_tcp(true));
            assert!(endpoint.socket_addr().is_some());
        }
        for (value, protocol, port) in [
            ("udp://1.1.1.1", DnsProtocol::Udp, 53),
            ("tcp://dns.google:5353", DnsProtocol::Tcp, 5353),
            ("tls://dns.google", DnsProtocol::Dot, 853),
            ("dot://dns.google:8853", DnsProtocol::Dot, 8853),
            ("https://dns.google/dns-query", DnsProtocol::Doh, 443),
            ("udp://[2001:4860:4860::8888]:5353", DnsProtocol::Udp, 5353),
        ] {
            let endpoint = DnsEndpoint::parse(value).unwrap();
            assert_eq!(endpoint.protocol, protocol);
            assert_eq!(endpoint.port, port);
            assert!(!endpoint.legacy);
            assert_eq!(endpoint.effective_tcp(false), protocol != DnsProtocol::Udp);
            assert_eq!(endpoint.effective_tcp(true), protocol != DnsProtocol::Udp);
        }
        let doh = DnsEndpoint::parse("https://DNS.Google?key=value").unwrap();
        assert_eq!(doh.host, "dns.google");
        assert_eq!(
            doh.url.unwrap().as_str(),
            "https://dns.google/dns-query?key=value"
        );
        let fallback = DnsEndpoint::parse("udp://[::1]:5353").unwrap().with_tcp();
        assert_eq!(fallback.protocol, DnsProtocol::Tcp);
        assert_eq!(fallback.socket_addr(), Some("[::1]:5353".parse().unwrap()));
    }

    #[test]
    fn rejects_malformed_or_ambiguous_endpoints() {
        for value in [
            "",
            "dns.google",
            "1.1.1.1:0",
            "udp://",
            "http://dns.google/dns-query",
            "udp://1.1.1.1/",
            "tcp://dns.google?q=1",
            "tls://dns.google#fragment",
            "https://user:pass@dns.google/dns-query",
            "https://@dns.google/dns-query",
            "https://dns.google/dns-query#fragment",
            "udp://dns.google:0",
            "tls://dns.google:",
            "udp://dns.google:65536",
            "tcp://dns.google:+53",
            "udp://2001:4860:4860::8888",
            "tls://[::1",
            "tls://[::1]garbage",
            "https:///dns.google/dns-query",
            "https://127.1/dns-query",
            "https://0x7f000001/dns-query",
            "tcp://bad_host",
            "tcp://-bad.host",
            "tcp://bad..host",
            "tcp:// host",
            "tls://dns.google\\evil",
        ] {
            assert!(DnsEndpoint::parse(value).is_err(), "accepted {value}");
        }
    }
}
