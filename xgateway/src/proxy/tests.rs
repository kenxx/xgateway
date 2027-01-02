//! Proxy behavior coverage organized by transport and session ownership.
use super::*;
use crate::{
    config::{GroupConfig, GroupKind, LbStrategy},
    dns::DnsTransport,
    group::HealthProbe,
    providers::ProviderDownloader,
};
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpStream, UdpSocket},
    task::JoinHandle,
    time::timeout,
};

mod support;
use support::*;

mod dns_fixture;
use dns_fixture::*;

mod builtin_targets;
mod dns_preview;
mod dns_protocols;
mod fd_resources;
mod managed_tcp;
mod managed_udp;
mod ss_handshake;
mod transport;
mod udp_lifecycle;
