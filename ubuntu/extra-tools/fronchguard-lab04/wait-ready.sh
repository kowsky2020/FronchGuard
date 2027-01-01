#!/bin/sh
set -eu

for i in $(seq 1 40); do
    if [ -S /run/fronchguard-lab04/health.sock ] &&
       /usr/sbin/nft list chain inet fg_lab04 admission >/dev/null 2>&1 &&
       /usr/sbin/nft list set inet fg_lab04 open_udp >/dev/null 2>&1
    then
        echo "LAB04 FIREWALL READY"
        exit 0
    fi
    sleep 0.25
done

echo "LAB04 FIREWALL NOT READY" >&2
exit 1
