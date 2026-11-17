#!/bin/sh
# A simulated office user (DEMO_USER) on the demo network, all traffic through the gateway:
# DNS lookups on the lab DNS server, intranet web pages, pings and a key-based SSH session
# on the lab SSH server every few rounds. Only lab addresses are contacted.
set -u
USER_NAME=${DEMO_USER:?set DEMO_USER}
DNS=10.66.20.53
ROUNDS_PER_SSH=${ROUNDS_PER_SSH:-4}
PAGES=${PAGES:-"/ /reports/ /hr/policy.html /news/ /missing.html"}
OPTS="-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o BatchMode=yes -o ConnectTimeout=5"

ip route replace default via 10.66.10.254
[ -f "/keys/$USER_NAME" ] || ssh-keygen -q -t ed25519 -N "" -C "$USER_NAME@corp.lab" -f "/keys/$USER_NAME"

lookup() { dig +short +time=2 +tries=1 "@$DNS" "$1" A | head -n 1; }

sleep 15
round=0
while true; do
  round=$((round + 1))
  web=$(lookup intranet.corp.lab)
  if [ -n "$web" ]; then
    for page in $PAGES; do
      curl -s -o /dev/null --max-time 5 -A "Mozilla/5.0 ($USER_NAME workstation)" \
        -H "Host: intranet.corp.lab" "http://$web$page" || true
      sleep $((RANDOM % 3 + 1))
    done
  fi
  lookup files.corp.lab >/dev/null
  ping -c 2 -W 1 10.66.20.80 >/dev/null 2>&1 || true
  if [ $((round % ROUNDS_PER_SSH)) -eq 1 ]; then
    ssh_host=$(lookup ssh.corp.lab)
    ssh $OPTS -i "/keys/$USER_NAME" "$USER_NAME@${ssh_host:-10.66.20.22}" \
      'id; uptime; ls -la; sleep 5' >/dev/null 2>&1 || true
  fi
  sleep $((RANDOM % 10 + 5))
done
