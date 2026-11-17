#!/bin/sh
# The lab DNS server (dnsmasq, corp.lab only). Every query is logged to syslog, which rsyslog
# forwards to the ADIS sensor (infrastructure/demo/config/rsyslog.conf).
set -eu
ip route replace default via 10.66.20.254
rsyslogd -f /etc/demo/rsyslog.conf
exec dnsmasq -k -C /etc/demo/dnsmasq.conf
