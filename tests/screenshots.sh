#!/usr/bin/env bash
# Renders docs/screenshots/*.png offscreen against the test slapd:
#   tests/run_test_server.sh tests/screenshots.sh
# Needs ImageMagick (magick) for PPM to PNG.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
app="$root/build/coro-ldap-browser"
out="$root/docs/screenshots"
work="$root/build/screenshots"
mkdir -p "$out" "$work"
profiles="$work/profiles.conf"
rm -f "$profiles"

server=(ldap://localhost:"$BROWSER_TEST_PORT" -D "$BROWSER_TEST_BIND_DN" -w "$BROWSER_TEST_PASSWORD"
	--allow-cleartext --name "Example Corp" --profiles "$profiles")
photo="uid=jdoe,ou=people,dc=example,dc=org"

shoot() {
	local name="$1"
	shift
	"$app" "${server[@]}" --screenshot "$work/$name.ppm" "$@" > /dev/null
	magick "$work/$name.ppm" -strip -define png:compression-level=9 "$out/$name.png"
	echo "$out/$name.png"
}

shoot browse-light --scene browse --select "$photo"
shoot browse-dark --scene browse --select "$photo" --dark
shoot search --scene search --search "michel" --select "cn=Paul Bernard,ou=people,dc=example,dc=org"
shoot edit --scene edit --select "$photo"
shoot new-entry --scene new-entry --select "ou=people,dc=example,dc=org"
shoot delete-confirm --scene delete --select "ou=groups,dc=example,dc=org"
shoot add-to-group --scene add-to-group --select "$photo" --search "eng"
shoot palette --scene palette --select "cn=Paul Bernard,ou=people,dc=example,dc=org" --search "pa"
shoot results-table --scene results-table --search "martin"
# reports.png and report-ad.png show Active Directory: made against a fake AD server, not slapd.
shoot report-ppolicy --scene report --search "Passwords expired"
# These change entries: after the others.
shoot classes --scene classes-pending --select "$photo" --search posixAccount
shoot conflict --scene conflict --select "$photo"
rm -rf "$work/history" # the changes of the scenes before
shoot history --scene history --select "$photo" --search "cn=Paul Bernard,ou=people,dc=example,dc=org"
cat >> "$profiles" <<CONF

[profile]
name=Production
security=ldaps
host=ldap.example.com
port=
auth=scram-sha-256
username=reader
verify_certificate=1
remember_password=0
CONF
shoot welcome --scene welcome
shoot connect --scene connect
cp -f "$out/browse-light.png" "$root/screenshot.png"
