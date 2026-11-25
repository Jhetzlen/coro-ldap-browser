#!/usr/bin/env bash
# Runs a command against a throwaway OpenLDAP slapd in Docker holding
# tests/slapd/fixture.ldif (plus one large binary value), then removes it:
#   tests/run_test_server.sh ctest --test-dir build --output-on-failure
# Without a command it prints the URL and waits for Ctrl-C.
# The command sees BROWSER_TEST_URL, BROWSER_TEST_BIND_DN, BROWSER_TEST_PASSWORD.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
port="${BROWSER_TEST_PORT:-3389}"
image=coro-ldap-browser-slapd
name="coro-ldap-browser-slapd-$$"

docker build -q -t "$image" "$here/slapd" > /dev/null
mkdir -p "$here/../build"
dir="$(mktemp -d "$(cd "$here/../build" && pwd)/slapd.XXXXXX")"
cleanup() {
	docker rm -f "$name" > /dev/null 2>&1 || true
	rm -rf "$dir"
}
trap cleanup EXIT
trap 'exit 130' INT

cp -f "$here/slapd/fixture.ldif" "$dir/fixture.ldif"
{
	printf '\ndn: cn=binary,ou=people,dc=example,dc=org\nobjectClass: inetOrgPerson\ncn: binary\nsn: binary\n'
	printf 'audio:: %s\n' "$(head -c 300 /dev/urandom | base64 -w0)"
} >> "$dir/fixture.ldif"
cat > "$dir/slapd.conf" <<CONF
include /etc/ldap/schema/core.schema
include /etc/ldap/schema/cosine.schema
include /etc/ldap/schema/inetorgperson.schema
modulepath /usr/lib/ldap
moduleload back_mdb
pidfile $dir/slapd.pid

database mdb
maxsize 67108864
suffix "dc=example,dc=org"
rootdn "cn=admin,dc=example,dc=org"
rootpw secret
directory $dir/data
access to * by * read
CONF
mkdir "$dir/data"

docker run -d --name "$name" --network host --user "$(id -u):$(id -g)" -v "$dir:$dir" "$image" \
	sh -c "slapadd -f $dir/slapd.conf -l $dir/fixture.ldif -q && exec slapd -f $dir/slapd.conf -h ldap://127.0.0.1:$port/ -d 0" \
	> /dev/null
for _ in $(seq 100); do
	if (exec 3<> "/dev/tcp/127.0.0.1/$port") 2> /dev/null; then break; fi
	if [[ "$(docker inspect -f '{{.State.Running}}' "$name")" != true ]]; then
		docker logs "$name" >&2
		exit 1
	fi
	sleep 0.1
done

export BROWSER_TEST_URL="ldap://127.0.0.1:$port"
export BROWSER_TEST_BIND_DN="cn=admin,dc=example,dc=org"
export BROWSER_TEST_PASSWORD=secret
if [[ $# -eq 0 ]]; then
	echo "slapd at $BROWSER_TEST_URL (bind $BROWSER_TEST_BIND_DN / $BROWSER_TEST_PASSWORD); Ctrl-C stops it"
	docker wait "$name" > /dev/null
else
	"$@"
fi
