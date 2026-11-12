FROM debian:trixie-slim
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends python3 iproute2 nftables iperf3 procps bpftool ethtool ca-certificates && rm -rf /var/lib/apt/lists/*
