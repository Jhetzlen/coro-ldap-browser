# Debian's OpenLDAP slapd with Cyrus SASL's plugins (SCRAM-SHA-256, GSSAPI) and an
# MIT Kerberos KDC,
# configured at run time by run_test_server.sh.
FROM debian:trixie-20261027-slim

RUN apt-get update \
	&& DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends slapd libsasl2-modules \
		libsasl2-modules-gssapi-mit krb5-kdc krb5-admin-server krb5-user \
	&& rm -rf /var/lib/apt/lists/*
