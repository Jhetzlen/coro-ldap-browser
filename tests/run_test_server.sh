#!/usr/bin/env bash
# Runs a command against a throwaway OpenLDAP slapd in Docker holding
# tests/slapd/fixture.ldif (plus one large binary value), then removes it:
#   tests/run_test_server.sh ctest --test-dir build --output-on-failure
# Without a command it prints how to connect and waits for Ctrl-C.
#
# The database has the syncprov overlay (RFC 4533, for the live feed), and
# cn=Monitor is readable by the rootdn when the image has back_monitor.
# slapd listens on ldap:// (StartTLS too), ldaps:// and an ldapi:// socket,
# with a throwaway CA. The command sees:
#   BROWSER_TEST_HOST, BROWSER_TEST_PORT, BROWSER_TEST_TLS_PORT, BROWSER_TEST_LDAPI,
#   BROWSER_TEST_CA, BROWSER_TEST_CLIENT_CERT, BROWSER_TEST_CLIENT_KEY,
#   BROWSER_TEST_BIND_DN, BROWSER_TEST_PASSWORD (the rootdn),
#   BROWSER_TEST_SCRAM_USER, BROWSER_TEST_SCRAM_PASSWORD (uid=jdoe's SASL login),
#   BROWSER_TEST_LARGE, BROWSER_TEST_LARGE_DN (the generated container below).
#
# BROWSER_TEST_LARGE=N (default 2500, 0 for none) generates
# ou=large,dc=example,dc=org with N entries cn=Person 00001...; the sssvlv
# overlay (server-side sort and VLV) is loaded when the image has it.
#
# Without Docker, slapd runs directly when it is installed (Debian: slapd
# libsasl2-modules), e.g. in WSL. BROWSER_TEST_WORKDIR puts the throwaway
# files elsewhere than build/ (LMDB wants a native filesystem, not a
# Windows drive mounted in WSL).
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
port="${BROWSER_TEST_PORT:-3389}"
tls_port=$((port + 1))
image=coro-ldap-browser-slapd
name="coro-ldap-browser-slapd-$$"

if command -v docker > /dev/null; then
	native=
	docker build -q -t "$image" "$here/slapd" > /dev/null
elif command -v slapd > /dev/null; then
	native=1
else
	echo "run_test_server.sh: needs Docker, or slapd installed (Debian: slapd libsasl2-modules)" >&2
	exit 1
fi
workdir="${BROWSER_TEST_WORKDIR:-$here/../build}"
mkdir -p "$workdir"
dir="$(mktemp -d "$(cd "$workdir" && pwd)/slapd.XXXXXX")"
pid=
cleanup() {
	if [[ -n "$native" ]]; then
		if [[ -n "$pid" ]]; then
			kill "$pid" 2> /dev/null || true
			wait "$pid" 2> /dev/null || true
		fi
	else
		docker rm -f "$name" > /dev/null 2>&1 || true
	fi
	rm -rf "$dir"
}
trap cleanup EXIT
trap 'exit 130' INT

# ---- certificates: a CA, the server (localhost, 127.0.0.1) and a client
cd "$dir"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 \
	-subj "/CN=coro-ldap-browser test CA" -keyout ca.key -out ca.pem 2> /dev/null
printf 'basicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:localhost,IP:127.0.0.1\n' > server.ext
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=localhost" \
	-keyout server.key -out server.csr 2> /dev/null
openssl x509 -req -in server.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 2 \
	-extfile server.ext -out server.pem 2> /dev/null
printf 'basicConstraints=CA:FALSE\nextendedKeyUsage=clientAuth\n' > client.ext
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/DC=org/DC=example/CN=client" \
	-keyout client.key -out client.csr 2> /dev/null
openssl x509 -req -in client.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 2 \
	-extfile client.ext -out client.pem 2> /dev/null
cd - > /dev/null

large="${BROWSER_TEST_LARGE:-2500}"
large_dn="ou=large,dc=example,dc=org"

# ---- configuration and data
cp -f "$here/slapd/fixture.ldif" "$dir/fixture.ldif"
{
	printf '\ndn: cn=binary,ou=people,dc=example,dc=org\nobjectClass: inetOrgPerson\ncn: binary\nsn: binary\n'
	printf 'audio:: %s\n' "$(head -c 300 /dev/urandom | base64 -w0)"
} >> "$dir/fixture.ldif"
if ((large > 0)); then
	{
		printf '\ndn: %s\nobjectClass: organizationalUnit\nou: large\n' "$large_dn"
		seq -f '%05g' 1 "$large" | awk -v parent="$large_dn" '{
			printf "\ndn: cn=Person %s,%s\nobjectClass: inetOrgPerson\ncn: Person %s\nsn: %s\n", $1, parent, $1, $1
		}'
	} >> "$dir/fixture.ldif"
fi
cat > "$dir/slapd.conf" <<CONF
include /etc/ldap/schema/core.schema
include /etc/ldap/schema/cosine.schema
include /etc/ldap/schema/inetorgperson.schema
include /etc/ldap/schema/nis.schema
modulepath /usr/lib/ldap
moduleload back_mdb
moduleload syncprov
pidfile $dir/slapd.pid
TLSCACertificateFile $dir/ca.pem
TLSCertificateFile $dir/server.pem
TLSCertificateKeyFile $dir/server.key
TLSVerifyClient try
authz-regexp "^uid=([^,]+)(,cn=[^,]+)?,cn=scram-sha-256,cn=auth\$" "uid=\$1,ou=people,dc=example,dc=org"

database mdb
maxsize 1073741824
suffix "dc=example,dc=org"
rootdn "cn=admin,dc=example,dc=org"
rootpw secret
sizelimit size.soft=500 size.prtotal=unlimited
directory $dir/data
index objectClass eq
index entryCSN,entryUUID eq
overlay syncprov
syncprov-checkpoint 100 10
syncprov-sessionlog 100
access to attrs=userPassword by self read by anonymous auth by * none
access to * by * read
CONF
sed -e 's/^moduleload syncprov$/&\nmoduleload sssvlv/' -e 's/^overlay syncprov$/&\noverlay sssvlv/' \
	"$dir/slapd.conf" > "$dir/slapd-sssvlv.conf"
# cn=Monitor (read only, for the rootdn), added when the image has back_monitor.
cat > "$dir/monitor.conf" <<CONF

database monitor
access to * by dn.exact="cn=admin,dc=example,dc=org" read by * none
CONF
mkdir "$dir/data"

socket="$dir/ldapi"
socket_url="ldapi://$(python3 -c 'import sys, urllib.parse; print(urllib.parse.quote(sys.argv[1], safe=""))' "$socket")"
start="conf=$dir/slapd.conf; if [ -e /usr/lib/ldap/sssvlv.la ] || [ -e /usr/lib/ldap/sssvlv.so ]; then conf=$dir/slapd-sssvlv.conf; fi; if [ -e /usr/lib/ldap/back_monitor.la ] || [ -e /usr/lib/ldap/back_monitor.so ]; then sed -i 's/^moduleload back_mdb\$/&\\nmoduleload back_monitor/' \$conf && cat $dir/monitor.conf >> \$conf; fi; slapadd -f \$conf -l $dir/fixture.ldif -q && exec slapd -f \$conf -h 'ldap://127.0.0.1:$port/ ldaps://127.0.0.1:$tls_port/ $socket_url' -d 0"
if [[ -n "$native" ]]; then
	sh -c "$start" > "$dir/slapd.log" 2>&1 &
	pid=$!
else
	docker run -d --name "$name" --network host --user "$(id -u):$(id -g)" -v "$dir:$dir" "$image" sh -c "$start" > /dev/null
fi
running() {
	if [[ -n "$native" ]]; then
		kill -0 "$pid" 2> /dev/null
	else
		[[ "$(docker inspect -f '{{.State.Running}}' "$name")" == true ]]
	fi
}
for _ in $(seq 100); do
	if [[ -S "$socket" ]] && (exec 3<> "/dev/tcp/127.0.0.1/$port") 2> /dev/null; then break; fi
	if ! running; then
		if [[ -n "$native" ]]; then cat "$dir/slapd.log" >&2; else docker logs "$name" >&2; fi
		exit 1
	fi
	sleep 0.1
done

export BROWSER_TEST_HOST=localhost
export BROWSER_TEST_PORT="$port"
export BROWSER_TEST_TLS_PORT="$tls_port"
export BROWSER_TEST_LDAPI="$socket"
export BROWSER_TEST_CA="$dir/ca.pem"
export BROWSER_TEST_CLIENT_CERT="$dir/client.pem"
export BROWSER_TEST_CLIENT_KEY="$dir/client.key"
export BROWSER_TEST_BIND_DN="cn=admin,dc=example,dc=org"
export BROWSER_TEST_PASSWORD=secret
export BROWSER_TEST_SCRAM_USER=jdoe
export BROWSER_TEST_SCRAM_PASSWORD=jdoe-secret
export BROWSER_TEST_LARGE="$large"
export BROWSER_TEST_LARGE_DN="$large_dn"
if [[ $# -eq 0 ]]; then
	echo "slapd: ldap://localhost:$port (StartTLS), ldaps://localhost:$tls_port, ldapi socket $socket"
	echo "CA $dir/ca.pem; client certificate $dir/client.pem, key $dir/client.key"
	echo "bind $BROWSER_TEST_BIND_DN / secret; SCRAM-SHA-256 jdoe / jdoe-secret. Ctrl-C stops it."
	if [[ -n "$native" ]]; then wait "$pid"; else docker wait "$name" > /dev/null; fi
else
	"$@"
fi
