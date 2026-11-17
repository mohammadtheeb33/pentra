#!/bin/sh
# Route through the gateway, install the workstations' public keys, then start rsyslog and sshd.
set -e
ip route replace default via 10.66.20.254
for user in alice bob; do
  waited=0
  while [ ! -s "/keys/$user.pub" ] && [ "$waited" -lt 120 ]; do
    sleep 1
    waited=$((waited + 1))
  done
  install -d -m 700 -o "$user" -g "$user" "/home/$user/.ssh"
  if [ -s "/keys/$user.pub" ]; then
    install -m 600 -o "$user" -g "$user" "/keys/$user.pub" "/home/$user/.ssh/authorized_keys"
  fi
done
ssh-keygen -A >/dev/null
rsyslogd
logger -p user.notice -t adis-demo "ssh server ready"
exec /usr/sbin/sshd -D
