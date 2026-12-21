#!/bin/bash
# Installs what the IPS engine needs on Ubuntu 24.04 (WSL2). Run with sudo.
set -e
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq --no-install-recommends nftables iproute2 iputils-ping curl tcpdump nmap \
    python3-sklearn python3-joblib python3-pandas python3-flask python3-matplotlib python3-pytest \
    python3-venv python3-dev iperf3 gcc libc6-dev \
    libnetfilter-queue-dev libnfnetlink-dev
python3 -m venv --system-site-packages /opt/aips-venv
/opt/aips-venv/bin/pip install -q NetfilterQueue==1.1.0
/opt/aips-venv/bin/python -c "import netfilterqueue, sklearn; print('Ready')"
