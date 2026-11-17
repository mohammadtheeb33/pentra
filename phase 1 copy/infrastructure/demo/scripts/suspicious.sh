#!/bin/sh
# A simulated misbehaving workstation, so the demo shows what unusual telemetry looks like.
# Every burst stays inside the lab's own server segment (10.66.20.0/24), which this lab owns:
#   - lookups of random, non-existent names (NXDOMAIN),
#   - a TCP connect check of a few common ports on the three lab servers,
#   - SSH logins for accounts that do not exist and with an unknown key (no passwords),
#   - requests for admin and configuration paths that the intranet does not have.
# Nothing here exploits anything; it only produces connection attempts and failures to log.
set -u
DNS=10.66.20.53
SERVERS="10.66.20.22 10.66.20.53 10.66.20.80"
PORTS="21 22 23 25 80 110 139 443 445 3306 3389 8080"
BURST_SECONDS=${BURST_SECONDS:-90}
OPTS="-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o BatchMode=yes -o ConnectTimeout=5"

ip route replace default via 10.66.10.254
[ -f /root/unknown ] || ssh-keygen -q -t ed25519 -N "" -C unknown -f /root/unknown

sleep 40
while true; do
  for _ in 1 2 3 4 5; do
    name=$(head -c 12 /dev/urandom | od -An -tx1 | tr -d ' \n')
    dig +short +time=1 +tries=1 "@$DNS" "$name.corp.lab" A >/dev/null 2>&1 || true
  done
  for server in $SERVERS; do
    for port in $PORTS; do
      nc -z -w 1 "$server" "$port" >/dev/null 2>&1 || true
    done
  done
  for account in root admin oracle alice; do
    ssh $OPTS -i /root/unknown "$account@10.66.20.22" true >/dev/null 2>&1 || true
  done
  for path in /admin /.env /wp-login.php /phpmyadmin/ /backup.zip; do
    curl -s -o /dev/null --max-time 5 -A "lab-scanner/1.0" -H "Host: intranet.corp.lab" \
      "http://10.66.20.80$path" || true
  done
  sleep "$BURST_SECONDS"
done
