#!/bin/bash
# Installs the tools the lab, the attack scripts and the recorder need.
# Ubuntu 24.04 (WSL2). Run with sudo, after scripts/setup_ubuntu.sh:
#     sudo bash lab/setup.sh
set -e
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq --no-install-recommends \
    tcpdump nmap hping3 hydra apache2-utils python3-paramiko \
    iproute2 nftables curl iputils-ping

missing=0
for tool in tcpdump nmap nping hping3 hydra ab nft; do
    if path=$(command -v "$tool"); then
        printf '%-8s %s\n' "$tool" "$path"
    else
        echo "MISSING: $tool"; missing=1
    fi
done
python3 -c "import paramiko" || missing=1
[ "$missing" = 0 ] || { echo "Some tools are missing, see above."; exit 1; }
echo "lab tools ready"
