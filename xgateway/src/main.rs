use anyhow::Result;
use clap::Parser;
use std::{net::SocketAddr, path::PathBuf};

#[derive(Parser)]
#[command(name = "xgatewayd", version, about = "IPv4 eBPF VLAN proxy gateway")]
struct Args {
    #[arg(short = 'c', long, default_value = "/etc/xgateway/config.yaml")]
    config: PathBuf,
    /// Parse and compile configuration/providers without changing host networking.
    #[arg(long)]
    check: bool,
    #[arg(long, default_value = "/usr/lib/xgateway/xgateway-ebpf")]
    bpf_object: PathBuf,
    /// Optional Prometheus listener. The only endpoint is GET /metrics.
    #[arg(long)]
    metrics_listen: Option<SocketAddr>,
}
#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "xgateway=info".into()),
        )
        .init();
    let args = Args::parse();
    if args.check {
        xgateway::runtime::check(&args.config).await?;
        println!("configuration and ordered rules are valid");
        Ok(())
    } else {
        xgateway::runtime::run(&args.config, &args.bpf_object, args.metrics_listen).await
    }
}
