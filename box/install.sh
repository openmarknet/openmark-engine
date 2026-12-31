#!/bin/bash
# Step 2 on the sandbox server, as root. Builds /sandbox/root, the small read-only system every job sees.
# gVisor, Foundry and solc are compared with their published checksums, and the Ubuntu packages with their signature. One difference stops the script before anything is installed.
set -euo pipefail; export DEBIAN_FRONTEND=noninteractive
[ "$(uname -m)" = x86_64 ] || { echo "wrong processor type"; exit 1; }
[ ! -e /sandbox/root ] || { echo "already installed, nothing changed"; exit 1; }
D=$(mktemp -d); trap 'kill $(jobs -p) 2>/dev/null || true; rm -rf "$D"' EXIT; cd "$D"
# A download that hangs is tried again after 15 seconds.
printf 'timeout = 15\ntries = 6\n' > wgetrc; export WGETRC=$D/wgetrc
g() { curl -fsSL --retry 3 --connect-timeout 15 --speed-limit 1000 --speed-time 15 -o "$2" "$1"; }

g https://storage.googleapis.com/gvisor/releases/release/latest/x86_64/gvisor.tar.bz2 gvisor.tar.bz2 & A=$!
g https://github.com/foundry-rs/foundry/releases/download/v1.11.0/foundry_v1.11.0_linux_amd64.tar.gz foundry.tar.gz & B=$!
g https://github.com/argotorg/solidity/releases/download/v0.8.35/solc-static-linux solc & C=$!
wait $A; wait $B; wait $C
echo "931dbcbdd7ec8f9d1da8560add77c9ad96aed98e089d8931d7d058e084aaf77cf2e492bdd156b5e809c9eae29fea231fca26947f013f38540f2023f619997e7b  gvisor.tar.bz2" | sha512sum -c
echo "efd0d8fedb6d8d07c33a66ce3743fe146b63d5f7f673f3e5b77538a0e9088b99  foundry.tar.gz" | sha256sum -c
echo "fa8ac9a32d301ad023a36ee5a29f8e291fe3200c60244e43c142539e82a617f4  solc" | sha256sum -c

apt-get update -qq; apt-get install -y -qq --no-install-recommends debootstrap python3-pip bzip2 >/dev/null
# The boxes use Ubuntu 24.04 with Python 3.12, as in the tested machine, so Slither is fetched for exactly that version.
( debootstrap --variant=minbase --include=python3-minimal,libpython3-stdlib noble root http://archive.ubuntu.com/ubuntu > boot.log 2>&1 || { tail -5 boot.log; exit 1; } ) & A=$!
( pip install -q --no-compile --target py --python-version 3.12.3 --only-binary=:all: --platform manylinux2014_x86_64 --platform manylinux_2_17_x86_64 --platform manylinux_2_28_x86_64 --platform manylinux_2_34_x86_64 "slither-analyzer==0.11.4" 2>&1 | tail -5 ) & B=$!
( mkdir gv fd; tar xjf gvisor.tar.bz2 -C gv; tar xzf foundry.tar.gz -C fd ) & C=$!
wait -n; wait -n; wait -n

grep -i 'valid release signature' boot.log
mkdir -p root/in root/work root/tool; cp -a py root/tools; chown -R root:root root/tools
chroot root /usr/bin/python3 -m compileall -q /tools || true
install -m 755 fd/forge root/usr/local/bin/forge; install -m 755 solc root/usr/local/bin/solc
rm -rf root/var/cache/apt root/var/lib/apt
cp -a gv/. /usr/local/bin/; chown root:root /usr/local/bin/runsc; chmod 755 /usr/local/bin/runsc
mkdir -p /sandbox/jobs; mv root /sandbox/root
du -sh /sandbox/root; runsc --version
