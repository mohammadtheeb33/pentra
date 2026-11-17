# One image for every simulated host of the ADIS Phase 1 demo network
# (infrastructure/demo/compose.yaml): the gateway router, the office workstations and the
# intranet web and DNS servers. The command picks the role (infrastructure/demo/scripts/).
FROM alpine:3.20
RUN apk add --no-cache \
        iproute2 iptables tcpdump softflowd \
        curl bind-tools openssh-client netcat-openbsd \
        nginx dnsmasq rsyslog
COPY scripts/ /opt/demo/
COPY config/ /etc/demo/
ENTRYPOINT []
