# Postfix and Dovecot as they come with Debian 13, to compare with. No checks of SPF, DKIM and
# DMARC, and no spam filter. OpenDKIM only signs, and only when that is asked for.
FROM debian:trixie
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
    postfix dovecot-core dovecot-lmtpd dovecot-imapd dovecot-flatcurve opendkim opendkim-tools && rm -rf /var/lib/apt/lists/*
RUN useradd --system --uid 5000 --user-group vmail
COPY postfix/dovecot.conf /etc/dovecot/dovecot.conf
COPY postfix/start.sh /start.sh
CMD ["/bin/bash", "/start.sh"]
