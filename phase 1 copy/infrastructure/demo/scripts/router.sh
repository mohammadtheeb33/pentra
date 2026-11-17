#!/bin/sh
# The demo network's gateway: routes between the office and server segments only, and is the
# network tap of the demo. Everything that crosses it is
#   - written to rotating PCAP files (/captures, a host folder) for Wireshark,
#   - exported as IPFIX by softflowd to GoFlow2 (NetFlow/IPFIX collection),
#   - seen by the ADIS agent, which shares this network namespace (live capture + syslog).
# Forwarding to any other network (the SOC segment, the host, the internet) is dropped.
set -eu
OFFICE=lan-office
SERVERS=lan-servers
GOFLOW2=${GOFLOW2_ADDRESS:-10.66.99.30:2055}
ROTATE=${PCAP_ROTATE_SECONDS:-300}

iptables -P FORWARD DROP
iptables -F FORWARD
iptables -A FORWARD -i "$OFFICE" -o "$SERVERS" -j ACCEPT
iptables -A FORWARD -i "$SERVERS" -o "$OFFICE" -j ACCEPT

mkdir -p /captures
softflowd -d -i "$OFFICE" -n "$GOFLOW2" -v 10 \
  -t general=20 -t tcp=20 -t udp=20 -t icmp=20 -t maxlife=60 -T full &
# Every lab packet except the SOC segment's own traffic (agent -> API, IPFIX -> GoFlow2).
tcpdump -i any -n -U -Z root -G "$ROTATE" -w '/captures/demo-%Y%m%d-%H%M%S.pcap' \
  'not net 10.66.99.0/24' &

trap 'kill $(jobs -p) 2>/dev/null; exit 0' TERM INT
echo "gateway ready: forwarding $OFFICE <-> $SERVERS, IPFIX to $GOFLOW2, PCAP to /captures"
wait
