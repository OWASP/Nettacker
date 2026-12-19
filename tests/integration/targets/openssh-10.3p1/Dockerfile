# Alpine 3.24 is the release Nettacker's sshole module targets. Its current
# openssh package (10.3_p1-r2) is already patched, and the vulnerable packages
# are no longer on the Alpine mirrors. OpenSSH 10.3p1 is the upstream release
# Alpine 3.24 shipped before that backport, and it has no musl workaround.
FROM alpine:3.24

ARG OPENSSH_VERSION=10.3p1
ARG OPENSSH_SHA256=56682a36bb92dcf4b4f016fd8ec8e74059b79a8de25c15d670d731e7d18e45f4

RUN apk add --no-cache build-base linux-headers openssl openssl-dev wget zlib zlib-dev \
    && wget -O /tmp/openssh.tar.gz \
        "https://cdn.openbsd.org/pub/OpenBSD/OpenSSH/portable/openssh-${OPENSSH_VERSION}.tar.gz" \
    && echo "${OPENSSH_SHA256}  /tmp/openssh.tar.gz" | sha256sum -c - \
    && tar -xzf /tmp/openssh.tar.gz -C /tmp \
    && cd "/tmp/openssh-${OPENSSH_VERSION}" \
    && ./configure \
        --prefix=/usr \
        --sysconfdir=/etc/ssh \
        --libexecdir=/usr/lib/ssh \
        --with-privsep-path=/var/empty \
        --with-privsep-user=sshd \
        --without-pam \
        --disable-wtmp \
        --disable-lastlog \
    && make -j"$(nproc)" \
    && make install \
    && apk del build-base linux-headers openssl-dev wget zlib-dev \
    && rm -rf /tmp/openssh* /var/cache/apk/*

# alice is locked with '*' and bob has a real SHA-512 hash. That is the
# sshole setup: sshd borrows bob's salt, and musl crypt() returns '*' for a
# password longer than 256 bytes.
RUN id sshd >/dev/null 2>&1 || adduser -D -H -h /var/empty -s /sbin/nologin sshd \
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
