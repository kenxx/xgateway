//! Daemon orchestration and its management adapter.
//!
//! The supervisor is the sole publisher; selectors read immutable snapshots.

use crate::api::{
    self, Command,
    auth::Identity,
    candidates::{self, Fetch, FileInput, Inputs, Source},
    host::HostManager,
    persistence::{ApiError, CommitIntent, ControlStore, NewIntent, NewOperation},
    snapshots::SnapshotCache,
};
use crate::{
    bpf::Bpf,
    config::Config,
    dhcp::{DhcpService, DhcpUpdate},
    dns::{DnsIpRecord, DnsMapSink, DnsServer, DnsSnapshot, DnsState, RulesResolver},
    group::GroupManager,
    lifecycle::GroupRegistry,
    metrics::{MetricsFuture, MetricsSource, sample},
    network::NetworkState,
    providers::ProviderManager,
    proxy::{
        NodeSelector, ProxyDnsTransport, ProxyDownloader, ProxyServer, SelectedNode, SsHealthProbe,
    },
    rules::{RuleSet, Rules},
    store::Store,
};
use anyhow::{Context, Result, anyhow, bail};
use arc_swap::{ArcSwap, ArcSwapOption};
use management::{GatewayApi, KernelFlowControl};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    net::{Ipv4Addr, SocketAddr},
    path::{Path, PathBuf},
    sync::{Arc, Mutex, Weak},
    time::{Duration, Instant, SystemTime},
};
use tokio::{
    sync::watch,
    task::{JoinHandle, JoinSet},
};

#[path = "runtime/automation.rs"]
mod automation;
#[path = "runtime/bootstrap.rs"]
mod bootstrap;
#[path = "runtime/config_watch.rs"]
mod config_watch;
#[path = "runtime/dataplane.rs"]
mod dataplane;
#[path = "runtime/endpoints.rs"]
mod endpoints;
#[path = "runtime/listeners.rs"]
mod listeners;
#[path = "runtime/maintenance.rs"]
mod maintenance;
#[path = "runtime/management/mod.rs"]
mod management;
#[path = "runtime/metrics.rs"]
mod metrics;
#[path = "runtime/observation.rs"]
mod observation;
#[path = "runtime/publication.rs"]
mod publication;
#[path = "runtime/recovery.rs"]
mod recovery;
#[path = "runtime/reload.rs"]
mod reload;
#[path = "runtime/resources/mod.rs"]
mod resources;
#[path = "runtime/selector.rs"]
mod selector;
#[path = "runtime/snapshot.rs"]
mod snapshot;
#[path = "runtime/state_locator.rs"]
mod state_locator;
#[path = "runtime/supervisor.rs"]
mod supervisor;
#[path = "runtime/telemetry.rs"]
mod telemetry;
#[path = "runtime/traffic.rs"]
mod traffic;
#[path = "runtime/validation.rs"]
mod validation;

pub use dataplane::monotonic_ns;
pub use supervisor::run;
pub use validation::check;

use automation::*;
use bootstrap::*;
use dataplane::*;
use endpoints::*;
use listeners::*;
use maintenance::*;
use metrics::*;
use observation::*;
use publication::*;
use recovery::*;
use reload::*;
use selector::*;
use snapshot::*;
use state_locator::*;
#[cfg(test)]
use supervisor::next_preparation;

#[cfg(test)]
#[path = "runtime/reload_tests.rs"]
mod reload_tests;
#[cfg(test)]
#[path = "runtime/tests.rs"]
mod tests;
#[cfg(test)]
#[path = "runtime/wiring_tests.rs"]
mod wiring_tests;
