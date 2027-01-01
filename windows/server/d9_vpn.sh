#!/bin/bash
set -euo pipefail
test "$(id -u)" = 0
. /etc/os-release
test "$VERSION_CODENAME" = resolute
if ! command -v tailscale >/dev/null; then
  tmp=$(mktemp -d)
  curl --fail --silent --show-error --max-time 30 https://pkgs.tailscale.com/stable/ubuntu/resolute.noarmor.gpg -o "$tmp/public.gpg"
  test "$(gpg --homedir "$tmp" --show-keys --with-colons "$tmp/public.gpg" | awk -F: '/^fpr:/{print $10; exit}')" = 2596A99EAAB33821893C0A79458CA832957F5868
  install -m644 "$tmp/public.gpg" /usr/share/keyrings/tailscale-archive-keyring.gpg
  echo 'deb [signed-by=/usr/share/keyrings/tailscale-archive-keyring.gpg] https://pkgs.tailscale.com/stable/ubuntu resolute main' >/etc/apt/sources.list.d/tailscale.list
  apt-get update -o Dir::Etc::sourcelist=sources.list.d/tailscale.list -o Dir::Etc::sourceparts=- -o APT::Get::List-Cleanup=0
  apt-get install -y --no-install-recommends tailscale
fi
cat >/etc/fg-d9.nft <<'EOF'
table inet fg_d9
flush table inet fg_d9
table inet fg_d9 {
 chain inbound {
  type filter hook input priority -50; policy accept;
  iifname "tailscale0" ip daddr 192.0.2.10 udp dport 27018 accept
  iifname "tailscale0" ip daddr 192.0.2.10 tcp dport {27031,27032} accept
  iifname "tailscale0" drop
 }
 chain transit {
  type filter hook forward priority -50; policy accept;
  iifname "tailscale0" drop
  oifname "tailscale0" drop
 }
}
EOF
nft -c -f /etc/fg-d9.nft
nft -f /etc/fg-d9.nft
install -d /etc/systemd/system/tailscaled.service.d
printf '[Service]\nExecStartPre=/usr/sbin/nft -f /etc/fg-d9.nft\n' >/etc/systemd/system/tailscaled.service.d/fg-d9.conf
systemctl daemon-reload
systemctl enable --now tailscaled
tailscale up --shields-up --hostname=fg-beta --accept-dns=false --accept-routes=false --advertise-routes=192.0.2.10/32 --timeout=15m
tailscale status --self --peers=false
