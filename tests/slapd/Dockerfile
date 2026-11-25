# Debian's OpenLDAP slapd, configured at run time by run_test_server.sh.
FROM debian:trixie-20261027-slim

RUN apt-get update \
	&& DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends slapd \
	&& rm -rf /var/lib/apt/lists/*
