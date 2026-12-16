# Exim and Dovecot as they come with Debian 13, to compare with. No checks of SPF, DKIM and
# DMARC, and no spam filter. Exim only signs when that is asked for.
FROM debian:trixie
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
    exim4-daemon-light dovecot-core dovecot-lmtpd dovecot-imapd openssl && rm -rf /var/lib/apt/lists/*
RUN useradd --system --uid 5000 --user-group vmail
COPY postfix/dovecot.conf /etc/dovecot/dovecot.conf
COPY exim/exim.conf /exim.conf
COPY exim/start.sh /start.sh
CMD ["/bin/bash", "/start.sh"]
