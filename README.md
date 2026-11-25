# coro-ldap-browser

A read-only desktop browser for LDAP directories, several at once: each
connection gets a tab with its own tree, search and entry view. C++23 with the
[Slint](https://slint.dev) UI toolkit, on
[coro-ldap](https://github.com/Jhetzlen/coro-ldap) (`jhetz::ldap`).

![screenshot](screenshot.png)

- **Connections**: `ldap://`, `ldap://` + StartTLS, `ldaps://`, `ldapi://` (Unix socket);
  anonymous, simple bind, SASL EXTERNAL (TLS client certificate or socket peer
  credentials), SASL SCRAM-SHA-256, and SASL GSSAPI when coro-ldap is built with
  `JHETZ_LDAP_WITH_GSSAPI`. TLS: verify or not, CA file, client certificate and key.
  The form shows only the fields that apply and checks them inline; a password on
  plain `ldap://` needs the explicit "Allow cleartext password" opt-in.
- **Saved connections** in `~/.config/coro-ldap-browser/profiles.conf` (no password).
  "Remember the password" puts it in the system keyring (Secret Service on Linux,
  Credential Manager on Windows); without one, it is not saved anywhere.
- **Tabs**: each connection has its own session and worker thread, so a slow
  server never holds up another tab or the window. Closing a tab disconnects it.
- **Tree**: loaded on expand, a spinner per loading node, arrow keys
  (↑↓ move, → expand, ← collapse or go to the parent, Enter toggles), Refresh (F5).
- **Search**: base, scope (base object, one level, subtree) and an RFC 4515 filter;
  Enter runs it. Double-click a result, or "Show in tree", to expand the tree to it.
- **Entry**: attribute name filter, operational attributes (`+`) on demand, one row
  per value, long values cut to one line with the full text below on click, binary
  values as `<51 bytes, image/jpeg>` with base64 on demand, copy DN / value (buttons
  or right-click).
- **Errors** in one sentence ("Invalid credentials: check the bind DN and password"),
  the library's full message behind "Details".
- Full UTF-8 in DNs, values and filters.

## Layout

- `src/model.*`: value formatting, attribute rows, the DIT tree (no I/O, no UI)
- `src/connect_params.*`: transport, authentication and TLS choices, validation
- `src/session.*`: the LDAP calls over `ldap::sync::connection`, friendly errors
- `src/profiles.*`, `src/secret_store*`: saved connections and the keyring
- `src/worker.*`: a thread that runs jobs one at a time
- `src/app.*`: the UI glue, one tab per connection; `src/main.cpp`: options
- `src/dump.*`: `--dump`; `src/screenshot.*`: offscreen rendering for `--screenshot`
- `ui/app.slint`: the window
- `tests/`: Catch2 tests, and `run_test_server.sh` for a throwaway slapd

The Slint event loop owns the main thread. Every tab has a worker thread for
its LDAP calls, and one more thread talks to the keyring; results come back
with `slint::invoke_from_event_loop`. A closed tab's worker is joined on a
thread of its own.

## Build

Needs GCC 16+, CMake 3.25+, Ninja, ICU and OpenSSL (for coro-ldap), and
libsecret (`pkg-config libsecret-1`) on Linux. An installed Slint C++ 1.19+ is
used if CMake finds it (`-DCMAKE_PREFIX_PATH=<slint prefix>`); otherwise Slint
v1.19.1 is fetched and built from source, which needs Rust and cargo (1.95+)
and takes several minutes the first time (`CARGO_BUILD_JOBS=6` limits it).

```sh
cmake -B build -G Ninja -DCMAKE_BUILD_TYPE=Debug
cmake --build build -j6
```

coro-ldap comes from `../coro-ldap` if that checkout exists
(`-DCORO_LDAP_SOURCE_DIR=...` to change it), else from GitHub (tag v0.1.0).
`-DBROWSER_BUILD_GUI=OFF` builds only the model layer and its tests, without Slint.

## Run

```sh
build/coro-ldap-browser                                   # the connect form
build/coro-ldap-browser ldap://localhost:3389 -D cn=admin,dc=example,dc=org -w secret --allow-cleartext --connect
build/coro-ldap-browser ldaps://localhost:3390 --ca ca.pem -Y EXTERNAL --cert client.pem --key client.key --connect
build/coro-ldap-browser ldap://localhost:3389 --dump      # the tree and attributes as text, no window
```

Options: `URL`, `-D binddn`, `-w password`, `-Y EXTERNAL|SCRAM-SHA-256|GSSAPI`,
`-U user`, `-b base`, `-Z` (StartTLS), `--allow-cleartext`, `--insecure`,
`--ca file`, `--cert file`, `--key file`, `--name tab`, `--profiles file`,
`--connect`, `--dump`, and `--screenshot file.ppm [--select dn | --screenshot-form]`
(renders offscreen after opening two tabs; how `screenshot.png` was made).

## Tests

`tests/run_test_server.sh` starts Debian's slapd in Docker with a throwaway
CA: `ldap://localhost:3389` (StartTLS too), `ldaps://localhost:3390`, and an
`ldapi://` socket under `build/`. Bind `cn=admin,dc=example,dc=org` / `secret`,
or SCRAM-SHA-256 as `jdoe` / `jdoe-secret`; the entries are in
`tests/slapd/fixture.ldif`, some non-ASCII, some binary. It runs the command
given and removes the container:

```sh
tests/run_test_server.sh ctest --test-dir build --output-on-failure
tests/run_test_server.sh       # just the server, until Ctrl-C
```

Without the server, the session tests are skipped.
`BROWSER_TEST_SECRET_SERVICE=1` adds a test that writes and erases one item in
the real keyring.
