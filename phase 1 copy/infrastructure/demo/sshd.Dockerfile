# The demo network's SSH server: Debian OpenSSH with PAM, logging through rsyslog, which
# forwards authentication logs (RFC 5424 over TCP) and the rest (RFC 3164 over UDP) to the
# ADIS sensor on the gateway. Accounts "alice" and "bob" accept only their workstation's
# key; no account has a password.
FROM debian:12-slim
RUN apt-get update \
    && apt-get install -y --no-install-recommends openssh-server rsyslog bsdutils iproute2 \
    && rm -rf /var/lib/apt/lists/* \
    && mkdir -p /run/sshd \
    && sed -i '/imklog/s/^/#/' /etc/rsyslog.conf \
    && for user in alice bob; do useradd --create-home --shell /bin/bash "$user" \
       && usermod -p '*' "$user"; done
COPY sshd/demo-sshd.conf /etc/ssh/sshd_config.d/adis-demo.conf
COPY sshd/forward.conf /etc/rsyslog.d/50-adis-forward.conf
COPY sshd/entrypoint.sh /entrypoint.sh
ENTRYPOINT ["/bin/sh", "/entrypoint.sh"]
