#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Run the packet filter only in a fresh network namespace.
set -euo pipefail
cd "$(dirname "$0")/../root"
exec unshare --net bash -eu <<'TEST'
ip link set lo up
ip link add uplink type dummy
ip link set uplink up
ip addr add 192.0.2.2/24 dev uplink
ip -6 addr add fd77::2/64 dev uplink nodad
probe() {
    python3 - "$1" <<'PY'
import errno
import socket
import sys

blocked = sys.argv[1] == "blocked"
for host in ("192.0.2.1", "fd77::1", "127.0.0.1", "::1"):
    for port in (53, 853, 8888):
        family = socket.AF_INET6 if ":" in host else socket.AF_INET
        with socket.socket(family, socket.SOCK_DGRAM) as sock:
            try:
                sock.sendto(b"probe", (host, port))
            except PermissionError as error:
                assert error.errno == errno.EPERM and blocked and host not in ("127.0.0.1", "::1")
            else:
                assert not blocked or host in ("127.0.0.1", "::1")
PY
}
probe allowed
nft -f usr/lib/enzimos/vpn-lock.nft
probe blocked
nft -f usr/lib/enzimos/vpn-lock.nft
probe blocked
nft destroy table inet enzimos_vpn_lock
probe allowed
TEST
