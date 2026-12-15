# Postfix and Dovecot as they come with Debian 13, to compare with. No milters: no checks of
# SPF, DKIM and DMARC, no spam filter.
FROM debian:trixie
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
    postfix dovecot-core dovecot-lmtpd dovecot-imapd && rm -rf /var/lib/apt/lists/*
RUN useradd --system --uid 5000 --user-group vmail
COPY dovecot.conf /etc/dovecot/dovecot.conf
COPY start.sh /start.sh
CMD ["/bin/bash", "/start.sh"]
