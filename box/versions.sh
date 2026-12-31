#!/bin/bash
# Step 3 on the sandbox server, as root. Adds the official Solidity compilers and the usual libraries to the read-only system every job sees.
# Usage: versions.sh <folder with compilers.txt and libraries.txt>
# Every file except the test library of Foundry, which is taken by its commit, is compared with its published checksum. One difference stops the script before anything is installed. Nothing that was downloaded is run here.
set -euo pipefail
L=$(realpath "$1"); R=/sandbox/root
[ -x $R/usr/local/bin/solc ] || { echo "the sandbox is not installed"; exit 1; }
[ ! -e $R/solc ] && [ ! -e $R/libs ] || { echo "already installed, nothing changed"; exit 1; }
D=$(mktemp -d -p /sandbox); trap 'rm -rf "$D"' EXIT; cd "$D"; mkdir solc libs get
g() { curl -fsSL --proto '=https' --retry 4 --connect-timeout 15 --speed-limit 1000 --speed-time 20 -o "$2" "$1"; }; export -f g

# Compilers: checksum, version, name of the file at the publisher.
awk '{print $2, $3}' "$L/compilers.txt" | xargs -P 6 -L 1 bash -c 'g "https://binaries.soliditylang.org/linux-amd64/$1" "solc/$0"'
awk '{print $1 "  solc/" $2}' "$L/compilers.txt" | sha256sum -c --quiet
cp $R/usr/local/bin/solc solc/0.8.35
chmod 755 solc/*

# Libraries: checksum, name@version, address. Only their Solidity files, their licence and package.json are kept.
n=0; while read -r sum name url; do n=$((n+1)); g "$url" "get/$n.tgz"; echo "$sum  get/$n.tgz" | sha512sum -c --quiet
  to="libs/${name%@*}/${name##*@}"; mkdir -p "$to"
  tar xzf "get/$n.tgz" -C "$to" --strip-components=1 --no-same-owner --no-same-permissions --wildcards --wildcards-match-slash '*.sol' '*/package.json' '*/LICENSE*' 2>/dev/null || [ -n "$(find "$to" -name '*.sol' -print -quit)" ]
done < "$L/libraries.txt"
# The test library of Foundry has no official package, so it is taken by its exact commit (version 1.18.0).
g https://codeload.github.com/foundry-rs/forge-std/tar.gz/429be6ed31a005436cf769b5919680a53d3cefac get/std.tgz; sha256sum get/std.tgz
mkdir -p libs/forge-std/1.18.0; tar xzf get/std.tgz -C libs/forge-std/1.18.0 --strip-components=1 --no-same-owner --no-same-permissions

# No links out of the folder, nothing that can be started except the compilers, and nobody but root can change it.
[ -z "$(find libs solc ! -type f ! -type d -print -quit)" ] || { echo "a link or a special file was in a download"; exit 1; }
chown -R root:root solc libs; find libs -type d -exec chmod 755 {} +; find libs -type f -exec chmod 644 {} +
mv solc $R/solc; mv libs $R/libs
echo "$(ls $R/solc | wc -l) compilers, $(find $R/libs -name '*.sol' | wc -l) library files"; du -sh $R/solc $R/libs; df -h / | tail -1
