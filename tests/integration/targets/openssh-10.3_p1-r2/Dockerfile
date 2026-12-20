# Alpine 3.24's own openssh-server 10.3_p1-r2 includes the CVE-2026-123158 fix.
# The accounts match the vulnerable target so the only difference is the sshd build.
FROM alpine:3.24

RUN apk add --no-cache \
        'openssh=10.3_p1-r2' \
        'openssh-server=10.3_p1-r2' \
        'openssh-keygen=10.3_p1-r2' \
        'openssh-sftp-server=10.3_p1-r2' \
        openssl \
    && ssh-keygen -A \
    && adduser -D -s /bin/sh alpine \
    && adduser -D -s /bin/sh bob \
    && BOB_HASH="$(openssl rand -hex 24 | openssl passwd -6 -stdin)" \
    && awk -v hash="$BOB_HASH" -F: 'BEGIN{OFS=":"} $1=="bob" {$2=hash} {print}' \
        /etc/shadow > /tmp/shadow \
    && awk -F: 'BEGIN{OFS=":"} $1=="alpine" {$2="*"} {print}' \
        /tmp/shadow > /etc/shadow \
    && chmod 640 /etc/shadow \
    && rm /tmp/shadow \
    && printf '\nPasswordAuthentication yes\nPermitRootLogin no\n' >> /etc/ssh/sshd_config

EXPOSE 22

HEALTHCHECK --interval=5s --timeout=3s --start-period=5s --retries=20 \
    CMD nc -z 127.0.0.1 22

CMD ["/usr/sbin/sshd", "-D", "-e"]
