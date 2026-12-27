#!/usr/bin/env bash
# Runs a command against a throwaway OpenLDAP slapd in Docker holding
# tests/slapd/fixture.ldif (plus one large binary value), then removes it:
#   tests/run_test_server.sh ctest --test-dir build --output-on-failure
# Without a command it prints how to connect and waits for Ctrl-C.
#
# The database has the syncprov overlay (RFC 4533, for the live feed) and
# ppolicy (password policies), and
# cn=Monitor is readable by the rootdn when the image has back_monitor.
# slapd listens on ldap:// (StartTLS too), ldaps:// and an ldapi:// socket,
# with a throwaway CA. The command sees:
#   BROWSER_TEST_HOST, BROWSER_TEST_PORT, BROWSER_TEST_TLS_PORT, BROWSER_TEST_LDAPI,
#   BROWSER_TEST_CA, BROWSER_TEST_CLIENT_CERT, BROWSER_TEST_CLIENT_KEY,
#   BROWSER_TEST_BIND_DN, BROWSER_TEST_PASSWORD (the rootdn),
#   BROWSER_TEST_SCRAM_USER, BROWSER_TEST_SCRAM_PASSWORD (uid=jdoe's SASL login),
#   BROWSER_TEST_LARGE, BROWSER_TEST_LARGE_DN (the generated container below),
#   BROWSER_TEST_KRB5_PRINCIPAL, KRB5_CONFIG, KRB5CCNAME: a ticket for jdoe from a
#   throwaway Kerberos KDC (only when its tools are there: always so with Docker).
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
kdc_port=$((port + 2))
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
		if [[ -s "$dir/kdc.pid" ]]; then
			kill "$(cat "$dir/kdc.pid")" 2> /dev/null || true
		fi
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
sasl-host localhost
sasl-realm EXAMPLE.ORG
authz-regexp "^uid=([^,]+)(,cn=[^,]+)?,cn=gssapi,cn=auth\$" "uid=\$1,ou=people,dc=example,dc=org"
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
# Password policies (ppolicy): slapd 2.5+, whose overlay brings its schema. Its default policy does
# not exist until a test adds it: nothing is enforced for the others.
if [[ -n "$native" && ( ! -e /usr/lib/ldap/ppolicy.la && ! -e /usr/lib/ldap/ppolicy.so || -e /etc/ldap/schema/ppolicy.schema ) ]]; then
	echo "run_test_server.sh: no usable ppolicy overlay, its tests are skipped" >&2
else
	sed -i -e 's/^moduleload syncprov$/&\nmoduleload ppolicy/' \
		-e 's/^overlay syncprov$/overlay ppolicy\nppolicy_default "cn=default,ou=ppolicy,dc=example,dc=org"\n&/' "$dir/slapd.conf"
fi
sed -e 's/^moduleload syncprov$/&\nmoduleload sssvlv/' -e 's/^overlay syncprov$/&\noverlay sssvlv/' \
	"$dir/slapd.conf" > "$dir/slapd-sssvlv.conf"
# cn=Monitor (read only, for the rootdn), added when the image has back_monitor.
cat > "$dir/monitor.conf" <<CONF

database monitor
access to * by dn.exact="cn=admin,dc=example,dc=org" read by * none
CONF
mkdir "$dir/data"

# ---- Kerberos: a KDC for EXAMPLE.ORG, the service ldap/localhost and a ticket for jdoe
cat > "$dir/krb5.conf" <<CONF
[libdefaults]
	default_realm = EXAMPLE.ORG
	dns_lookup_realm = false
	dns_lookup_kdc = false
	dns_canonicalize_hostname = false
	rdns = false
	qualify_shortname = ""
[realms]
	EXAMPLE.ORG = {
		kdc = 127.0.0.1:$kdc_port
	}
[domain_realm]
	localhost = EXAMPLE.ORG
CONF
cat > "$dir/kdc.conf" <<CONF
[kdcdefaults]
	kdc_listen = 127.0.0.1:$kdc_port
	kdc_tcp_listen = 127.0.0.1:$kdc_port
[realms]
	EXAMPLE.ORG = {
		database_name = $dir/principal
		key_stash_file = $dir/stash
		acl_file = $dir/kadm5.acl
	}
CONF
cat > "$dir/start_kdc.sh" <<'KDC'
# Sourced by the server's shell, before slapd: exports what slapd needs too.
if command -v krb5kdc > /dev/null && command -v kadmin.local > /dev/null && command -v kinit > /dev/null; then
	export KRB5_CONFIG="$dir/krb5.conf" KRB5_KDC_PROFILE="$dir/kdc.conf" KRB5RCACHEDIR="$dir"
	kdb5_util create -s -r EXAMPLE.ORG -P throwaway > /dev/null
	kadmin.local -p admin@EXAMPLE.ORG -q "addprinc -randkey ldap/localhost" > /dev/null
	kadmin.local -p admin@EXAMPLE.ORG -q "ktadd -k $dir/ldap.keytab ldap/localhost" > /dev/null
	kadmin.local -p admin@EXAMPLE.ORG -q "addprinc -pw jdoe-secret jdoe" > /dev/null
	krb5kdc -P "$dir/kdc.pid"
	export KRB5_KTNAME="FILE:$dir/ldap.keytab"
	for _ in 1 2 3 4 5 6 7 8 9 10; do
		if echo jdoe-secret | kinit -c "FILE:$dir/ccache" jdoe > /dev/null 2>&1; then break; fi
		sleep 0.2
	done
fi
KDC

socket="$dir/ldapi"
socket_url="ldapi://$(python3 -c 'import sys, urllib.parse; print(urllib.parse.quote(sys.argv[1], safe=""))' "$socket")"
start="dir=$dir; . $dir/start_kdc.sh; conf=$dir/slapd.conf; if [ -e /usr/lib/ldap/sssvlv.la ] || [ -e /usr/lib/ldap/sssvlv.so ]; then conf=$dir/slapd-sssvlv.conf; fi; if [ -e /usr/lib/ldap/back_monitor.la ] || [ -e /usr/lib/ldap/back_monitor.so ]; then sed -i 's/^moduleload back_mdb\$/&\\nmoduleload back_monitor/' \$conf && cat $dir/monitor.conf >> \$conf; fi; slapadd -f \$conf -l $dir/fixture.ldif -q && exec slapd -f \$conf -h 'ldap://127.0.0.1:$port/ ldaps://127.0.0.1:$tls_port/ $socket_url' -d 0"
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
if [[ -s "$dir/ccache" ]]; then
	export BROWSER_TEST_KRB5_PRINCIPAL=jdoe@EXAMPLE.ORG
	export KRB5_CONFIG="$dir/krb5.conf"
	export KRB5CCNAME="FILE:$dir/ccache"
fi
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
